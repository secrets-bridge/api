// Command api is the Secrets Bridge Control Plane API.
//
// It owns the workflow / RBAC / audit / metadata domain backed by
// PostgreSQL and Redis. Agents and the dashboard SPA communicate with
// this service over HTTPS.
//
// Hard rules (from the project BRD):
//   - No secret values are ever stored, logged, or returned by this
//     service. Provider values live exclusively in the source provider
//     (Vault, AWS Secrets Manager, etc.) and are only touched by the
//     agent inside the target boundary.
//   - The service is stateless; durable state lives in PostgreSQL,
//     short-lived coordination lives in Redis.
//   - Every privileged action emits an audit event with a correlation
//     ID propagated from the originating request.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/internal/handlers"
	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/internal/observability"
	"github.com/secrets-bridge/api/internal/services"
	"github.com/secrets-bridge/api/pkg/keymgmt"
	"github.com/secrets-bridge/api/pkg/runtime"
	"github.com/secrets-bridge/api/pkg/storage"
)

func main() {
	logger := observability.NewLogger(os.Getenv("LOG_LEVEL"))
	slog.SetDefault(logger)

	cfg := loadConfig()
	if err := cfg.ValidateEnv(); err != nil {
		logger.Error("config env", "error", err)
		os.Exit(1)
	}
	if err := cfg.ValidateMFADevFlag(); err != nil {
		logger.Error("config mfa-dev flag", "error", err)
		os.Exit(1)
	}
	logger.Info("starting secrets-bridge api",
		"version", buildVersion,
		"addr", cfg.Addr,
		"env", cfg.Env,
		"shutdown_grace", cfg.ShutdownGrace,
	)
	if cfg.Env == ModeDev {
		logger.Warn("SB_ENV=dev — LocalKMS allowed, dev seeder will run if local_users is empty. Do NOT use this in production.")
	}
	if cfg.MFADevAllowPwd {
		logger.Warn("SB_MFA_DEV_ALLOW_PWD=true — Tier 2 step-up is BYPASSED for all live sessions. Interim unblock only; remove before any production rollout.")
	}

	// Storage wiring. The pool is required; the api refuses to start
	// without it because every meaningful endpoint depends on Postgres.
	// LOG_LEVEL=debug shows the migration tool's chatter; production
	// deploys are expected to stay at info or above.
	storageCfg, err := storage.LoadConfig()
	if err != nil {
		logger.Error("storage config", "error", err)
		os.Exit(1)
	}
	bootCtx, bootCancel := context.WithTimeout(context.Background(), 60*time.Second)
	if err := storage.Migrate(bootCtx, storageCfg); err != nil {
		bootCancel()
		logger.Error("storage migrate", "error", err)
		os.Exit(1)
	}
	pool, err := storage.Open(bootCtx, storageCfg)
	if err != nil {
		bootCancel()
		logger.Error("storage open", "error", err)
		os.Exit(1)
	}
	// Runtime (Redis) wiring. Required like storage — every meaningful
	// CP operation relies on coordination primitives. Idempotency,
	// locks, rate limit, and pub/sub all live here.
	runtimeCfg, err := runtime.LoadConfig()
	if err != nil {
		bootCancel()
		logger.Error("runtime config", "error", err)
		os.Exit(1)
	}
	rdb, err := runtime.Open(bootCtx, runtimeCfg)
	if err != nil {
		bootCancel()
		logger.Error("runtime open", "error", err)
		os.Exit(1)
	}
	defer func() {
		_ = rdb.Close()
		pool.Close()
	}()

	// KMS bootstrap. Backend chosen via SB_KMS_BACKEND env var:
	//   - "local" (default): SB_WRAP_MASTER_KEY env var. Dev / single-node.
	//   - "vault-transit":   SB_KMS_VAULT_* env vars. OSS-first prod.
	// Same fail-fast posture as storage and runtime — the CP refuses to
	// start without a working KeyManager. Reuses bootCtx so the timeout
	// covers vault-transit's auth handshake too.
	km, err := keymgmt.FromEnv(bootCtx, cfg.Env)
	bootCancel()
	if err != nil {
		logger.Error("keymgmt bootstrap", "error", err)
		os.Exit(1)
	}
	logger.Info("keymgmt backend ready", "key_id", km.CurrentKeyID())

	// Object storage for media. Not configured is allowed (logo writes
	// answer 503); misconfigured or unreachable refuses to boot. See
	// objectstore.go.
	objStore, objCfg, err := openObjectStore(context.Background(), cfg.Env)
	if err != nil {
		logger.Error("object storage", "error", err)
		os.Exit(1)
	}
	cfg.ObjectStore, cfg.ObjectStoreConfig = objStore, objCfg
	if objStore != nil {
		logger.Info("object storage ready", "bucket", objCfg.Bucket, "region", objCfg.Region,
			"endpoint_override", objCfg.Endpoint != "", "path_style", objCfg.PathStyle, "sse", objCfg.SSE)
	} else {
		logger.Warn("object storage not configured (SB_OBJECTSTORE_BUCKET unset): logo uploads are disabled")
	}

	// Bootstrap admin assignment. Idempotent: if any user already
	// holds an admin grant, this is a no-op. v1 escape hatch so the
	// platform is usable before OIDC + a real login flow ship.
	if cfg.BootstrapAdminUserID != "" {
		if err := bootstrapAdminGrant(context.Background(), pool, cfg.BootstrapAdminUserID, logger); err != nil {
			logger.Error("bootstrap admin grant", "error", err)
			os.Exit(1)
		}
	}

	logRetiredEnv(logger, cfg.RetiredEnvSet)

	// Local-admin bootstrap. Creates the seed admin user + role
	// assignment on first boot when local_users is empty. Idempotent
	// once any local user exists.
	localUsersRepo := storage.NewLocalUsers(pool)
	authSvc := services.NewAuthService(
		localUsersRepo,
		storage.NewRoles(pool),
		storage.NewUserRoles(pool),
		storage.NewAuditEvents(pool),
	)
	if cfg.BootstrapAdminEmail != "" && cfg.BootstrapAdminPassword != "" {
		bootCtx2, bootCancel2 := context.WithTimeout(context.Background(), 30*time.Second)
		id, err := authSvc.BootstrapLocalAdmin(bootCtx2, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword)
		bootCancel2()
		if err != nil {
			logger.Error("bootstrap local admin", "error", err)
			os.Exit(1)
		}
		if id != "" {
			logger.Info("bootstrap local admin created", "user_id", id, "email", cfg.BootstrapAdminEmail)
		} else {
			logger.Info("bootstrap local admin skipped (users already exist)")
		}
	}

	// Dev seeder. Runs only when SB_ENV=dev AND local_users is
	// empty. Creates three users (admin / approver / requester) bound
	// to the matching system roles, then logs the credentials ONCE so
	// the operator can capture them from the boot output. The password
	// is either SB_DEV_SEED_PASSWORD (shared, useful for UAT) or
	// generated per user at random.
	if cfg.Env == ModeDev {
		bootCtx3, bootCancel3 := context.WithTimeout(context.Background(), 30*time.Second)
		seeded, err := authSvc.BootstrapDevUsers(bootCtx3, cfg.DevSeedPassword)
		bootCancel3()
		if err != nil {
			logger.Error("bootstrap dev users", "error", err)
			os.Exit(1)
		}
		if len(seeded) == 0 {
			logger.Info("bootstrap dev users skipped (users already exist)")
		} else {
			logger.Warn("================================================================")
			logger.Warn("DEV SEEDER — capture these credentials, they are logged ONCE")
			logger.Warn("================================================================")
			for _, u := range seeded {
				logger.Warn("dev user seeded",
					"email", u.Email,
					"role", u.Role,
					"password", u.Password,
				)
			}
			logger.Warn("================================================================")
		}
	}

	app := newApp(cfg, logger, pool, rdb, km, authSvc)

	errCh := make(chan error, 1)
	go func() {
		if err := app.Listen(cfg.Addr); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
	case err := <-errCh:
		logger.Error("listener exited", "error", err)
		os.Exit(1)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer cancel()
	if err := app.ShutdownWithContext(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
	logger.Info("shutdown complete")
}

func newApp(cfg Config, logger *slog.Logger, pool *storage.Pool, rdb *runtime.Client, km keymgmt.KeyManager, authSvc *services.AuthService) *fiber.App {
	app := fiber.New(fiber.Config{
		AppName:      "secrets-bridge-api",
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
		// JSON error bodies so typed clients (the SPA's client.ts) can
		// parse `{"error": ...}` instead of Fiber v3's default plain
		// text (which the SPA would show as a literal `HTTP <status>`).
		// 5xx bodies are generic and logged server-side with the
		// correlation ID; 4xx messages (e.g. the step-up modal reason)
		// pass through. See jsonErrorHandler in errors.go.
		ErrorHandler: jsonErrorHandler(logger),
	})

	// Middleware order is intentional: request ID first so every other
	// middleware (including the logger) can read it from the context.
	app.Use(middleware.RequestID())
	app.Use(middleware.Logger(logger))
	app.Use(middleware.Recover(logger))

	// Probes and metrics are public; they must answer before auth so
	// kubelet and Prometheus can scrape without credentials. Readyz
	// gates on a fresh Postgres ping so kubelet removes the pod from
	// the Service when the database becomes unreachable.
	probes := handlers.NewProbes()
	probes.AddReadinessCheck("postgres", func(ctx context.Context) error {
		return pool.Ping(ctx)
	})
	probes.AddReadinessCheck("redis", func(ctx context.Context) error {
		return rdb.Ping(ctx)
	})
	app.Get("/healthz", probes.Healthz)
	app.Get("/readyz", probes.Readyz)
	app.Get("/metrics", handlers.Metrics)

	// Repositories + services + handlers wired off the pool/rdb so
	// concrete state lives in one place. Each new endpoint group adds
	// a handler + a Mount call below.
	agentRepo := storage.NewAgents(pool)
	auditRepo := storage.NewAuditEvents(pool)
	jobRepo := storage.NewSyncJobs(pool)
	roleRepo := storage.NewRoles(pool)
	userRoleRepo := storage.NewUserRoles(pool)
	workflowRepo := storage.NewWorkflows(pool)
	policyRepo := storage.NewPolicies(pool)
	wrapRepo := storage.NewSecretWraps(pool)
	requestRepo := storage.NewAccessRequests(pool)
	approvalRepo := storage.NewApprovals(pool)
	secretsRepo := storage.NewSecrets(pool)
	projectRepo := storage.NewProjects(pool)
	environmentRepo := storage.NewEnvironments(pool)
	revealSessionRepo := storage.NewRevealSessions(pool)

	agentSvc := services.NewAgentService(agentRepo, auditRepo, rdb)
	jobSvc := services.NewJobService(jobRepo, auditRepo)
	wrapSvc := services.NewWrapService(wrapRepo, auditRepo, km)

	// R-follow-up #2 (api#121) — SettingsService backs the live
	// PlatformReservedPriority cap. Load cache from DB at boot;
	// subscribe to Redis pub/sub for cross-pod invalidation. If
	// Redis is unavailable, the per-pod TTL backstop still keeps
	// values fresh.
	platformSettingsRepo := storage.NewPlatformSettings(pool)
	settingsSvc := services.NewSettingsService(
		pool, platformSettingsRepo, auditRepo, rdb, logger,
	)
	{
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := settingsSvc.LoadCache(ctx); err != nil {
			logger.Warn("settings: initial cache load failed; falling back to on-demand reads",
				"err", err)
		}
		cancel()
	}

	// Subscribe to settings:<key>:changed for cross-pod invalidation.
	// Per §2 Q9 lock the receiver doesn't trust the message payload;
	// it re-fetches from the DB. The TTL backstop inside SettingsService
	// also catches missed messages within 5 minutes.
	for _, key := range services.Whitelist {
		key := key
		go func() {
			ctx := context.Background()
			channel := services.Channel(key)
			sub, err := rdb.Subscribe(ctx, channel)
			if err != nil {
				logger.Warn("settings: pub/sub subscribe failed; pod will rely on TTL backstop",
					"channel", channel, "err", err)
				return
			}
			defer func() { _ = sub.Close() }()
			for {
				if _, err := sub.Receive(ctx); err != nil {
					logger.Warn("settings: pub/sub receive failed; ending subscriber",
						"channel", channel, "err", err)
					return
				}
				settingsSvc.OnInvalidationMessage(ctx, key)
			}
		}()
	}

	policyEng := services.NewPolicyEngine(policyRepo, workflowRepo, auditRepo).
		WithEnvironments(environmentRepo).
		WithSettings(settingsSvc)
	requestSvc := services.NewRequestService(requestRepo, approvalRepo, wrapSvc, workflowRepo, policyEng, auditRepo, jobSvc).
		WithEnvironments(environmentRepo)
	secretsSvc := services.NewSecretsService(secretsRepo, auditRepo)

	// The control-plane Argo CD poller and its endpoint, discovery and
	// app-mapping routes were removed (secrets-bridge/gateway#13): the
	// Gateway is the only component that talks to Argo CD. Rows the
	// poller wrote stay readable on the request page as history.
	gitopsHistoryH := handlers.NewGitOpsHistory(storage.NewGitOpsObservations(pool), requestRepo)

	// Wire the back-edge: when a patch job terminates, RequestService
	// transitions the owning access_request to executed/failed AND,
	// starts observation through the Gateway path. The multiplexer that adds
	// pcSvc.OnDiscoverJobCompleted is installed AFTER pcSvc is built
	// below.

	agentsH := handlers.NewAgents(agentSvc).WithDirectMint(cfg.AllowDirectAgentMint)
	jobsH := handlers.NewJobs(jobSvc)
	adminH := handlers.NewAdmin(roleRepo, userRoleRepo, workflowRepo, policyRepo).
		WithAudit(auditRepo).
		WithSSODefaultRoles(storage.NewSSOStore(pool))
	// R-follow-up #5 slice 1c — adminH.WithHistory is called further
	// down where policyHistorySvc is constructed alongside the scoped
	// handlers (search for "policyHistorySvc := ").
	requestsH := handlers.NewRequests(requestSvc)
	wrapsH := handlers.NewWraps(requestSvc, wrapSvc, agentRepo, km).WithAllowUnsealed(cfg.AllowUnsealedWraps)
	if cfg.AllowUnsealedWraps {
		logger.Warn("SB_ALLOW_UNSEALED_WRAPS=true: wraps can reach agents without an X25519 key as plaintext over TLS, and agents can post plaintext values")
	}
	revealSessionSvc := services.NewRevealSessionService(
		revealSessionRepo, requestRepo, wrapSvc, policyEng, auditRepo,
	).WithEnvironments(environmentRepo)
	revealSessionsH := handlers.NewRevealSessions(revealSessionSvc)
	secretsH := handlers.NewSecrets(secretsSvc)
	permissionsH := handlers.NewPermissions()
	tenancyH := handlers.NewTenancy(projectRepo, environmentRepo)
	projectSecretsRepo := storage.NewProjectSecrets(pool)
	projectSecretsH := handlers.NewProjectSecrets(projectSecretsRepo, projectRepo, secretsRepo, environmentRepo)
	teamRepo := storage.NewTeams(pool)
	// Project and team logos: PNG/JPEG uploads re-encoded as PNG, served
	// back as images and reported as logo_version on project and team
	// bodies (including /users/me).
	logoRepo := storage.NewLogos(pool)
	logoSvc := services.NewLogoService(logoRepo, projectRepo, teamRepo, auditRepo)
	if cfg.ObjectStore != nil {
		logoSvc = logoSvc.WithStore(cfg.ObjectStore, cfg.ObjectStoreConfig)
		if cfg.LogoBackfill {
			startLogoBackfill(logger, rdb, logoSvc)
		} else {
			logger.Info("logo backfill switched off (" + envLogoBackfill + "=false)")
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		warnInlineLogos(ctx, logger, logoRepo)
		cancel()
	}
	tenancyH = tenancyH.WithLogos(logoSvc)
	teamsH := handlers.NewTeams(teamRepo).WithLogos(logoSvc)
	teamScopeResolver := auth.NewRepoTeamScopeResolver(teamRepo, projectRepo)
	// Slice N3: wire the cross-team validators onto RequestService now
	// that teams + projects + envs repos exist in scope. The
	// repositories' Get / Exists methods already satisfy the narrow
	// CrossTeam*Lookup interfaces defined in services.
	provConnRepo := storage.NewProviderConnections(pool)
	bindingRepo := storage.NewProjectProviderConnections(pool)
	requestSvc.WithCrossTeamRepos(teamRepo, projectRepo, environmentRepo, provConnRepo, bindingRepo)

	// Agent Onboarding MVP (api#178): wire enrollment-token generation +
	// self-enrollment onto the existing agent service. Mutates the same
	// agentSvc pointer AgentAuth + agentsH already hold; the certified
	// mint/heartbeat/auth paths are untouched.
	agentSvc.WithEnrollment(storage.NewAgentEnrollmentTokens(pool), provConnRepo).
		WithKeyRotation(storage.NewAgentKeyRotations(pool))
	// Discovery uploads are pinned to the uploading agent's own cluster +
	// provider type (agents row / bound connection), not the batch body.
	secretsSvc.WithAgentIdentity(agentRepo, provConnRepo)

	// Enforce the project_secrets binding on both plaintext-reveal
	// boundaries: submit-time (direct reveal + per-env request: a read
	// binding for this project/environment is REQUIRED and keys must be
	// inside its allowlist) and unwrap-time (bulk reveal session). The
	// same repos derive each read/patch job's provider config from the
	// bound catalog row. Without them the direct-reveal and per-env
	// request submits fail closed.
	requestSvc.WithProjectBindings(projectSecretsRepo, secretsRepo)

	// Gateway observation (api#294). OnJobCompleted reads the request
	// environment's observation_source once and starts Gateway tasks
	// for gateway, nothing for none (the default). There is no
	// control-plane observer to fall back to (secrets-bridge/gateway#13).
	observationSvc := services.NewGatewayObservationService(storage.NewObservationTasks(pool), auditRepo, services.GatewayObservationConfig{}).
		WithProjectBindings(projectSecretsRepo, secretsRepo)
	requestSvc.WithGatewayObservation(observationSvc)
	requestsH.WithObservations(observationSvc)
	revealSessionSvc.WithAllowlist(projectSecretsRepo, secretsRepo)
	// API-S-20: GET /requests/:id/wraps/:wrap_id hands out a wrap of the
	// reveal-session flow (direct reveal, or any wrap bundled in a
	// session) only inside an open, unexpired session of the caller and
	// under the same env-matching allowlist Open applies. Plain
	// approver-approved read wraps are unchanged.
	revealSessionSvc.WithWrapLookup(revealSessionRepo)
	requestSvc.WithRevealSessionGate(revealSessionSvc)

	// Slice P2/P3: ProviderConnectionsService for admin CRUD + the
	// developer dropdown + the discover-finished JobService hook.
	pcSvc := services.NewProviderConnections(provConnRepo, bindingRepo, auditRepo)
	if cfg.AllowInsecureVaultAddr {
		pcSvc = pcSvc.WithAllowInsecureVaultAddr(true)
		logger.Warn("SB_ALLOW_INSECURE_VAULT_ADDR=true — http:// vault.address values will be accepted")
	}
	if !cfg.ProviderConnRejectSecretValues {
		pcSvc = pcSvc.WithRejectSecretValues(false)
		logger.Warn("SB_PROVIDER_CONN_REJECT_SECRETS=false — secret-shaped value detection is OFF")
	}
	// EPIC Q (Slice Q1 + Q2): scoped self-service binding path. The
	// environment repo is available here; the rbacResolver +
	// teamScopeResolver wiring is finalized below after rbacResolver
	// is constructed (via pcSvc.WithBinderScope).
	pcSvc = pcSvc.WithEnvironments(environmentRepo)

	// Multiplex the JobService completion hook: RequestService handles
	// patch/read/cross_team transitions; ProviderConnectionsService
	// handles discover jobs (Slice P3). OnCompleted accepts a single
	// callback, so wire both through a wrapper.
	jobSvc.OnCompleted(func(ctx context.Context, job *storage.SyncJob) {
		requestSvc.OnJobCompleted(ctx, job)
		pcSvc.OnDiscoverJobCompleted(ctx, job)
	})
	// Reused by meH.WithIdentity to hydrate GET /users/me with the
	// caller's local_users row (email, display_name).
	localUsersRepoInApp := storage.NewLocalUsers(pool)

	// Slice H1 + H2: MFA factor storage + TOTP enrollment service.
	// The handler covers /users/me/mfa/factors + /users/me/mfa/totp/*;
	// WebAuthn (H3), challenge / verify (H4), and the mfa_enrolled
	// flag (H5) attach to the same `mfaH` in subsequent slices.
	mfaFactorRepo := storage.NewUserMFAFactors(pool)
	totpSvc := services.NewTOTPService(
		mfaFactorRepo,
		km,
		auditRepo,
		rdb,
		services.TOTPConfig{Issuer: cfg.MFATOTPIssuer},
	)
	mfaH := handlers.NewMFA(mfaFactorRepo, localUsersRepoInApp, totpSvc)

	// Slice H3: WebAuthn enrollment. The RP only constructs when the
	// operator sets BOTH RPID + RPOrigins — TOTP-only deployments
	// leave the WebAuthn knobs unset and the matching routes 503.
	var webauthnSvc *services.WebAuthnService
	if cfg.MFAWebAuthnRPID != "" && len(cfg.MFAWebAuthnRPOrigins) > 0 {
		built, err := services.NewWebAuthnService(
			mfaFactorRepo, localUsersRepoInApp, km, auditRepo, rdb,
			services.WebAuthnConfig{
				RPID:          cfg.MFAWebAuthnRPID,
				RPDisplayName: cfg.MFAWebAuthnRPDisplayName,
				RPOrigins:     cfg.MFAWebAuthnRPOrigins,
			},
		)
		if err != nil {
			logger.Error("webauthn: disabled", "err", err)
		} else {
			webauthnSvc = built
			mfaH = mfaH.WithWebAuthn(webauthnSvc)
		}
	}

	// RBAC resolver for the `auth.Require(perm)` middleware. Loads each
	// caller's user_role assignments + the role catalog at request time.
	//
	// api#375: wrapped in the device-session ceiling so every consumer
	// below inherits it, route guards and the service-layer scope
	// resolvers alike. A device session sees only the grants the
	// ceiling permits; a browser session passes through untouched.
	// Wrapping once here is why no route has to remember the ceiling.
	rbacResolver := auth.NewCeilingResolver(auth.NewRepoResolver(userRoleRepo, roleRepo))
	// Ceiling refusals are audited with the permission that was tried,
	// so an assistant probing the boundary is visible in the trail.
	auth.SetDeviceCeilingAuditor(auditRepo)

	// Slice N3: cross-team HTTP handler. Constructed here so it gets
	// the resolver pair already in scope.
	crossTeamH := handlers.NewCrossTeam(requestSvc, rbacResolver, teamScopeResolver)

	// Slice 3 of the team-hierarchy work: the approve / reject paths
	// now refuse with `out_of_scope_project` when the approver's
	// effective project access (PermSecretApprove, expanded through
	// the team subtree) doesn't cover the request's project_id.
	// WithApproverScope mutates the pointer in place, so the handler
	// built at the top of this block sees the change; no reassignment.
	requestSvc.WithApproverScope(rbacResolver, teamScopeResolver)

	// EPIC Q (api#101): scoped binder resolver pair finalizes here
	// because rbacResolver is constructed above.
	pcSvc.WithBinderScope(rbacResolver, teamScopeResolver)

	// EPIC R (api#108) Slice R2: scoped policy author resolver pair
	// finalizes here for the same reason. The PolicyEngine handles
	// admin Resolve unchanged; the new *ForScopedAuthor methods need
	// this to compute project coverage.
	policyEng.WithAuthorScope(rbacResolver, teamScopeResolver)
	// R-follow-up #3 (api#126) — the team-scoped author surface needs
	// the TeamRepository for its gate-2 team-exists check.
	policyEng.WithTeams(teamRepo)
	// R-follow-up #3 §2 C6 — enable the transactional lineage-change
	// audit for PUT /teams/:id when parent_team_id changes.
	teamsH.WithLineageAudit(teamRepo, auditRepo)

	// Project-scoped catalog (api#43 Slice B): GET /secrets restricts
	// results to the caller's project bindings unless they hold
	// secret.list at global scope. Team-scoped grants expand through
	// the descendant team subtree via teamScopeResolver.
	secretsH = secretsH.
		WithProjectScoping(projectSecretsRepo, rbacResolver).
		WithTeamScope(teamScopeResolver)

	// Submit-time tenancy gate (api#43 Slice C): POST /requests +
	// /requests/read refuse with 403 + error_kind when the caller's
	// scope doesn't cover the project / op / key set. Team-scoped
	// grants expand the same way as on the catalog read path.
	requestsH = requestsH.
		WithTenancyGate(projectSecretsRepo, secretsRepo, rbacResolver).
		// API-S-03: an env-scoped binding only governs a request made in
		// its own environment.
		WithTenancyEnvironments(environmentRepo).
		WithTeamScope(teamScopeResolver).
		// Best-effort display-name enrichment for the approver verify
		// panel (ui#87 follow-up) — team/project/env/connection names +
		// requester/filled-by display names. Metadata only.
		WithNameResolvers(teamRepo, projectRepo, environmentRepo, provConnRepo, localUsersRepoInApp)

	// Read-path tenancy isolation (P0): the project + environment +
	// project-secret read endpoints apply the SAME project scope as the
	// /users/me projection, so an authenticated-but-unscoped caller can
	// no longer enumerate projects / environments / bindings / secret
	// refs by hitting the API directly. List endpoints return only the
	// caller's covered rows (empty when they cover none); detail
	// endpoints 404 an out-of-scope id so existence never leaks.
	tenancyH = tenancyH.WithScope(rbacResolver, teamScopeResolver)
	// api#308: a re-parent or project move may not widen a team-scoped
	// gateway.bind grant of the caller (skills#103 phase 1).
	teamsH = teamsH.WithStructureCheck(rbacResolver, teamScopeResolver)
	projectSecretsH = projectSecretsH.WithScope(rbacResolver, teamScopeResolver)

	// API-N-05: project, environment and project-secret binding writes
	// emit an audit event with the session actor. (Role, user-role and
	// workflow writes audit through adminH.WithAudit above.)
	tenancyH = tenancyH.WithAudit(auditRepo)
	projectSecretsH = projectSecretsH.WithAudit(auditRepo)

	// "What are my projects?" projection (api#43 Slice D) — drives the
	// UI project switcher.
	meH := handlers.NewMe(projectRepo, rbacResolver).
		WithTeamScope(teamScopeResolver).
		WithIdentity(localUsersRepoInApp, teamRepo).
		WithEnvironments(environmentRepo).
		WithLogos(logoSvc)

	// Slice L4 — per-env dev endpoints. Sits next to meH; consumes the
	// project + env model + project_secrets binding + RequestService's
	// SubmitDirectReveal path.
	// The per-env request endpoint runs the same caller-scope step as
	// POST /requests/read before the service-level binding gate (api#154).
	devSecretsH := handlers.NewDevSecrets(
		projectRepo, environmentRepo, projectSecretsRepo, secretsRepo,
		requestSvc,
	).WithScope(rbacResolver, teamScopeResolver).
		WithReadScope(rbacResolver, teamScopeResolver) // API-N-04: env secret list is project-scoped

	// Session service (Slice A2). Owns the HttpOnly session cookie, the
	// only user credential (M1, api#191). Postgres is the source of
	// truth — sessions revoke immediately on logout. A Redis cache
	// layer is a future performance follow-up only if profiling shows
	// the per-request validation lookup is a hot spot.
	sessionSvc := services.NewSessionService(
		storage.NewSessions(pool),
		storage.NewAuditEvents(pool),
	)
	if cfg.MFADevAllowPwd {
		p := sessionSvc.Policy()
		p.DevAllowPwd = true
		sessionSvc = sessionSvc.WithPolicy(p)
	}

	// Slice H4: /auth/mfa/{challenge,verify} verify orchestration.
	// Dispatches to TOTP / WebAuthn under the hood + stamps
	// `last_mfa_at` on the caller's session on success. This is the
	// ONLY path that stamps last_mfa_at post-H4 (OIDC callback's
	// amr-based stamping is gated behind SB_OIDC_TRUSTED_AMR_MFA).
	mfaVerifySvc := services.NewMFAVerifyService(
		mfaFactorRepo, totpSvc, webauthnSvc, sessionSvc, auditRepo, rdb,
		services.MFAVerifyConfig{},
	)
	authMFAH := handlers.NewAuthMFA(mfaVerifySvc)
	// H3: factor deletes go through the audited service path.
	mfaH = mfaH.WithFactorDeleter(mfaVerifySvc)
	// Slice H5: /users/me carries `mfa_enrolled` so the SPA can route
	// brand-new users to /me/mfa instead of leaving them stuck on a
	// step-up modal with nothing to verify with. Single source of
	// truth — same `AnyEnrolled` check the step-up middleware uses.
	meH = meH.WithMFAEnrollment(mfaVerifySvc)

	// Authenticated API surface. Admin auth + RBAC + audit are stub
	// placeholders today; real implementations land with workflow
	// (issue #10). `AuthWith` resolves the actor from the session
	// cookie, then the dev-only X-User-Id header, then anonymous.
	// `Authorization: Bearer` is not read (M1, api#191).
	// Slice K — login-time MFA gate. When enabled, every authenticated
	// route requires the session to have been MFA-verified at least
	// once. The middleware has its own carve-out list for the routes
	// that MUST stay reachable to satisfy the gate (logout, /users/me,
	// /users/me/mfa/*, /auth/mfa/*). When the knob is off the
	// middleware is nil-passed and degrades to pass-through, so
	// existing step-up-only deployments are byte-for-byte unchanged.
	var requireStamped fiber.Handler
	if cfg.RequireMFAAtLogin {
		requireStamped = middleware.RequireMFAStamped(sessionSvc, mfaVerifySvc)
	}
	for _, w := range mfaAtLoginWarnings(cfg) {
		logger.Warn(w)
	}

	// Legacy X-User-Id identity header: honoured only when explicitly
	// opted in. Default OFF makes every deployment secure regardless of
	// SB_ENV. See middleware.AllowInsecureHeaderIdentity.
	middleware.AllowInsecureHeaderIdentity = cfg.AllowInsecureHeaderAuth
	if cfg.AllowInsecureHeaderAuth {
		logger.Warn("INSECURE: X-User-Id header identity is ENABLED (SB_ALLOW_INSECURE_HEADER_AUTH=true) — never set this on a routable deployment")
	}

	// What an account waiting for approval may still do.
	pendingAllowed := map[string]bool{
		"GET /api/v1/users/me":          true,
		"POST /api/v1/auth/logout":      true,
		"POST /api/v1/auth/oidc/logout": true,
	}

	v1Middlewares := []any{
		// API-S-20: nothing under /api/v1 may be cached by a browser or a
		// proxy. Wraps, reveal values, tokens, agent credentials, DEKs and
		// the TOTP seed all ride this group. First in the chain so even a
		// 401 from the gates below carries the header.
		middleware.NoStore(),
		middleware.AuthWith(sessionSvc),
		// Default-deny: everything under /api/v1 requires authentication
		// unless its path is in publicV1Paths. This is the group-level
		// backstop — per-route auth.Require still enforces specific
		// permissions on top. Without it, any handler wired without an
		// explicit auth check is silently world-readable (the P0 that
		// exposed /policies, /roles, /agents, etc. unauthenticated).
		//
		// The /api/v1/agents/:id/ subtree is exempt: it is the AgentAuth
		// group, authenticated by X-Agent-Secret, and is mounted UNDER
		// this gate — without the exemption the session gate rejects the
		// agent as anonymous before AgentAuth runs, which took the whole
		// data plane offline (agents could not heartbeat or claim jobs).
		// Every route under that prefix carries its own auth (AgentAuth,
		// or auth.Require on /agents/:id/revoke), so the exemption is safe.
		//
		// The /api/v1/gateways/ subtree (api#293) is exempt for the same
		// reason: E1 enroll is authenticated by its one-time token and
		// everything under /gateways/:id by GatewayAuth (X-Gateway-Secret).
		// The Gateway admin routes live under /admin/gateways, behind this
		// gate. sessionExemptPrefixes in routes.go lists both prefixes,
		// and a live test pins every route registered under them.
		middleware.RequireAuthedExcept(publicV1Paths, sessionExemptPrefixes...),
		// An account waiting for an admin's approval (api#266) may only
		// read /users/me and sign out; everything else is 403
		// account_pending_approval. Group-level for the same reason as
		// the gate above: a new route can't forget about it.
		middleware.RequireApprovedExcept(publicV1Paths, pendingAllowed),
		middleware.RBAC(),
		middleware.Audit(logger),
	}
	if requireStamped != nil {
		v1Middlewares = append(v1Middlewares, requireStamped)
	}
	v1 := app.Group("/api/v1", v1Middlewares...)

	// Authentication: public route, no auth gating. The UI POSTs
	// email + password here and gets the HttpOnly `sb_session` cookie
	// back; there is no token in the body. The rest of the platform
	// reads identity from `middleware.CtxKeyActor`, which the upstream
	// `middleware.AuthWith` populated from that session cookie (or,
	// in local dev only, the X-User-Id header).
	//
	// Rate limit per architect Q7 + NAT-aware tuning (Slice A1):
	// 30 attempts / 60s per source IP. The architect's original
	// 5/60s assumed each user has their own public IP; many ISPs
	// (notably carrier-grade NAT deployments) put dozens of legitimate
	// users behind one egress. The per-IP layer is an anti-scan
	// measure; per-account brute force is defended durably in
	// Postgres by `LockoutPolicy` (5 wrong → 15 min lock) which is
	// IP-independent and therefore NAT-safe.
	cookieMode := handlers.CookieModeProd
	if cfg.Env == ModeDev {
		// SB_ENV=dev allows http://localhost (Vite dev server) so
		// the Secure flag must come off; the SameSite=Strict +
		// HttpOnly attributes stay on regardless of mode.
		cookieMode = handlers.CookieModeDev
	}
	authH := handlers.NewAuth(authSvc).WithSessions(sessionSvc, cookieMode)
	v1.Post("/auth/login",
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "auth:login", Bucket: middleware.ByIP(),
			Limit: 30, Window: 60 * time.Second,
		}),
		authH.Login,
	)
	// Logout is rate-limited at the same bucket as login — a malicious
	// page can otherwise trigger session-revoke spam.
	v1.Post("/auth/logout",
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "auth:logout", Bucket: middleware.ByIP(),
			Limit: 30, Window: 60 * time.Second,
		}),
		authH.Logout,
	)

	// OIDC (Slice B). Mounted only when SB_OIDC_ISSUER is set so
	// existing local-admin-only deployments keep working unchanged.
	// All four endpoints are public — auth comes from the IdP / from
	// the cookie set by Callback / from the logout_token signature.
	if cfg.OIDCIssuer != "" {
		if err := cfg.ValidateOIDCGroupMap(); err != nil {
			logger.Error("oidc group map", "error", err)
			os.Exit(1)
		}
		oidcCtx, oidcCancel := context.WithTimeout(context.Background(), 30*time.Second)
		oidcSvc, err := services.NewOIDCService(oidcCtx, services.OIDCConfig{
			Issuer:                          cfg.OIDCIssuer,
			ClientID:                        cfg.OIDCClientID,
			ClientSecret:                    cfg.OIDCClientSecret,
			RedirectURL:                     cfg.OIDCRedirectURL,
			Scopes:                          strings.Fields(cfg.OIDCScopes),
			PostLogoutURL:                   cfg.OIDCPostLogout,
			GroupClaim:                      cfg.OIDCGroupClaim,
			GroupMap:                        cfg.OIDCGroupMap,
			TrustAMRForMFA:                  cfg.OIDCTrustAMRForMFA,
			AllowUnverifiedEmailNewAccounts: cfg.OIDCAllowUnverifiedEmailNewAccounts,
		}, localUsersRepoInApp, sessionSvc, auditRepo, rdb)
		oidcCancel()
		if err != nil {
			logger.Error("oidc bootstrap", "error", err)
			os.Exit(1)
		}
		// Slice E — attach the role reconciler. Without this the
		// reconciler short-circuits (JIT users have no grants). The
		// reconciler ONLY touches rows with `granted_by=system:oidc`
		// — admin assignments and the SB_BOOTSTRAP_ADMIN grant are
		// invisible to it.
		oidcSvc = oidcSvc.WithRoleReconciler(roleRepo, userRoleRepo)
		// api#268 — bind accounts by (issuer, subject) rather than by
		// email. Without this the service keeps the pre-#268 email-only
		// behaviour, which refuses any IdP that does not emit
		// `email_verified`, Microsoft Entra ID among them.
		oidcSvc = oidcSvc.WithUserIdentities(storage.NewUserIdentities(pool))
		oidcH := handlers.NewOIDC(oidcSvc, sessionSvc, cookieMode)
		// /start gets the same NAT-aware per-IP cap as /auth/login —
		// it's the public surface that can spawn IdP redirects.
		v1.Get("/auth/oidc/start",
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "auth:oidc:start", Bucket: middleware.ByIP(),
				Limit: 30, Window: 60 * time.Second,
			}),
			oidcH.Start,
		)
		// /callback gets the architect-pre-wired 60/60s — auth codes
		// are single-use so the cap is purely anti-scan.
		v1.Get("/auth/oidc/callback",
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "auth:oidc:callback", Bucket: middleware.ByIP(),
				Limit: 60, Window: 60 * time.Second,
			}),
			oidcH.Callback,
		)
		v1.Post("/auth/oidc/logout",
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "auth:oidc:logout", Bucket: middleware.ByIP(),
				Limit: 30, Window: 60 * time.Second,
			}),
			oidcH.Logout,
		)
		// Back-channel logout (RFC 8417). IdP-to-CP only; the cap is
		// per-IP so a malicious IdP can't flood us.
		v1.Post("/auth/oidc/backchannel",
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "auth:oidc:backchannel", Bucket: middleware.ByIP(),
				Limit: 60, Window: 60 * time.Second,
			}),
			oidcH.BackchannelLogout,
		)
		logger.Info("oidc client mounted", "issuer", cfg.OIDCIssuer)
	} else {
		logger.Info("oidc disabled (set SB_OIDC_ISSUER to enable)")
	}
	// OIDC callback bucket lands here once Slice B mounts the real
	// route; pre-wiring the limiter keeps Slice A1 self-contained.
	// Architect Q7 + NAT-aware: 60/60s per-IP (the auth code is
	// single-use, so the cap is purely anti-scan).

	// Admin-side endpoints.
	//
	// Each WRITE endpoint is gated by `auth.Require(perm)`, which
	// resolves the caller's identity from `middleware.CtxKeyActor`
	// (set by the stub `middleware.Auth()` from the `X-User-Id`
	// header today; real OIDC lands with api#26) and checks against
	// the canonical catalog (`auth.Catalog`). READ endpoints stay
	// unauthenticated for v1 so the UI can hydrate without a session;
	// list-level RBAC lands as a follow-up.
	v1.Post("/agents", auth.Require(auth.PermAgentMint, rbacResolver), agentsH.Mint)
	v1.Post("/agents/:id/revoke", auth.Require(auth.PermAgentRevoke, rbacResolver), agentsH.Revoke)
	// agent.list enforced (QA follow-up): this legacy list is OFF the
	// /api/v1/agents/ session-exempt prefix, so the session gate already
	// yields 401 for anonymous + agent-credential (X-Agent-Secret, no
	// session) callers; the explicit permission adds 403 for an
	// authenticated user without agent.list. Richer projection + filters
	// live on GET /admin/agents.
	v1.Get("/agents", auth.Require(auth.PermAgentList, rbacResolver), agentsH.List)
	// Agent enrollment v2 (api#178, skills#116): challenge, then enroll.
	// Auth = the enrollment token (and, for enroll, the challenge
	// response) ONLY. Both routes ARE under the /api/v1/agents/
	// session-exempt prefix by design (the enrolling client has no
	// session and no X-Agent-Secret yet); the token is validated in the
	// service. They are NOT on the AgentAuth :id group and are registered
	// before it. Rate limited per client IP: the routes are
	// unauthenticated.
	enrollLimit := middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
		Name: "agent:enroll", Bucket: middleware.ByIP(),
		Limit: 30, Window: 60 * time.Second,
	})
	v1.Post("/agents/enroll/challenge", enrollLimit, agentsH.EnrollChallenge)
	v1.Post("/agents/enroll", enrollLimit, agentsH.Enroll)
	// Key rotation, agent side (skills#116): X-Agent-Secret plus the
	// admin's rotation token, then proof of possession of the new key.
	// Registered before the AgentAuth group so the key fingerprint check
	// does not apply: the old private key may be the one that was lost.
	rotateAuth := middleware.AgentSecretAuth(agentSvc)
	rotateLimit := middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
		Name: "agent:key-rotation", Bucket: middleware.ByPathAgentID(),
		Limit: 10, Window: 60 * time.Second,
	})
	v1.Post("/agents/:id/key-rotation/challenge", rotateAuth, rotateLimit, agentsH.KeyRotationChallenge)
	v1.Post("/agents/:id/key-rotation", rotateAuth, rotateLimit, agentsH.ConfirmKeyRotation)

	// Agent management admin surface (api#179). Deliberately OFF the
	// /api/v1/agents/ session-exempt prefix (under /admin/agents), so the
	// global session gate applies AND each carries an explicit permission.
	// Never returns credentials.
	v1.Get("/admin/agents", auth.Require(auth.PermAgentList, rbacResolver), agentsH.AdminListAgents)
	v1.Get("/admin/agents/:id", auth.Require(auth.PermAgentList, rbacResolver), agentsH.AdminGetAgent)
	v1.Post("/admin/agents/:id/revoke", auth.Require(auth.PermAgentRevoke, rbacResolver), agentsH.Revoke)
	// Revoke an UNUSED enrollment token. Session-gated + agent.mint (not
	// under the exempt prefix — /agent-enrollment-tokens != /agents/).
	v1.Post("/agent-enrollment-tokens/:id/revoke", auth.Require(auth.PermAgentMint, rbacResolver), agentsH.RevokeEnrollmentToken)
	// POST /jobs is the manual admin enqueue surface. It accepts a
	// free-form job_type + payload, so it MUST carry a dedicated admin
	// permission (API-03) — otherwise any authenticated user could
	// pre-queue a malicious patch/read/discover job. Normal flows never
	// use this route: RequestService enqueues on approval and the worker
	// enqueues discover jobs, both via the storage layer directly. No
	// seed role carries job.enqueue, so this is fail-closed by default.
	v1.Post("/jobs", auth.Require(auth.PermJobEnqueue, rbacResolver), jobsH.Enqueue)

	// Tier-2 step-up gate (RequireFreshMFA): a session must carry a fresh
	// MFA stamp (within StepUpTTL) to run high-risk actions. It 401s with
	// `WWW-Authenticate: step-up` when stale, 412 mfa_enrollment_required
	// when the user has no factor at all, and fails closed when never
	// stamped. Defined here so the admin writes below, the direct-reveal
	// submit AND the request-lifecycle routes share one instance.
	requireMFA := middleware.RequireFreshMFA(sessionSvc, mfaVerifySvc)

	// Writes that change who can do what (api#192): each runs
	// behind requireMFA and records the actor's own roles on its audit
	// rows, after the permission check so a caller without it gets 403
	// and no step-up prompt.
	actorRoles := auth.RecordActorRoles(userRoleRepo)

	// Dynamic workflow + policy engine.
	v1.Post("/roles", auth.Require(auth.PermRoleEdit, rbacResolver), requireMFA, actorRoles, adminH.CreateRole)
	v1.Get("/roles", adminH.ListRoles)
	v1.Get("/roles/:id", adminH.GetRole)
	v1.Put("/roles/:id/permissions", auth.Require(auth.PermRoleEdit, rbacResolver), requireMFA, actorRoles, adminH.UpdateRolePermissions)
	v1.Delete("/roles/:id", auth.Require(auth.PermRoleEdit, rbacResolver), requireMFA, actorRoles, adminH.DeleteRole)

	v1.Post("/user-roles", auth.Require(auth.PermUserRoleEdit, rbacResolver), requireMFA, actorRoles, adminH.GrantUserRole)
	v1.Get("/user-roles", adminH.ListAllUserRoles)
	v1.Delete("/user-roles/:id", auth.Require(auth.PermUserRoleEdit, rbacResolver), requireMFA, actorRoles, adminH.RevokeUserRole)
	v1.Get("/users/:userID/roles", adminH.ListUserRoles)
	// Admin user lookup (api#240): names and emails for the user ids in
	// team members and role assignments, and a search for the grant and
	// member forms. Gated on the permissions that manage those lists.
	v1.Get("/users", auth.RequireAnyOfGlobal(rbacResolver, auth.PermUserRoleEdit, auth.PermTeamEdit),
		handlers.NewUsers(localUsersRepoInApp).Lookup)

	// Accounts waiting for an admin's approval (api#266). Approving
	// grants a role, so all three need a global user_role.edit.
	approvalsH := handlers.NewUserApprovals(localUsersRepoInApp, auditRepo)
	v1.Get("/users/pending", auth.Require(auth.PermUserRoleEdit, rbacResolver), approvalsH.ListPending)
	v1.Post("/users/:id/approve", auth.Require(auth.PermUserRoleEdit, rbacResolver), requireMFA, actorRoles, approvalsH.Approve)
	v1.Post("/users/:id/decline", auth.Require(auth.PermUserRoleEdit, rbacResolver), approvalsH.Decline)

	v1.Post("/workflows", auth.Require(auth.PermWorkflowEdit, rbacResolver), requireMFA, actorRoles, adminH.CreateWorkflow)
	v1.Get("/workflows", adminH.ListWorkflows)
	// R-follow-up #1 (api#118): static path MUST come BEFORE the
	// dynamic /workflows/:id route below — otherwise "scoped-policy-
	// authorable" would match the :id parameter.
	v1.Get("/workflows/scoped-policy-authorable",
		auth.RequireAny(auth.PermPolicyAuthor, rbacResolver),
		adminH.ListScopedAuthorableWorkflows)
	v1.Get("/workflows/:id", adminH.GetWorkflow)
	v1.Put("/workflows/:id", auth.Require(auth.PermWorkflowEdit, rbacResolver), requireMFA, actorRoles, adminH.UpdateWorkflow)
	// ?delete_policy_rules=true deletes the rules routing to it as well,
	// so it also needs policy.edit, like every other rule delete.
	v1.Delete("/workflows/:id", auth.Require(auth.PermWorkflowEdit, rbacResolver),
		auth.RequireWhen(handlers.DeletesPolicyRules, auth.Require(auth.PermPolicyEdit, rbacResolver)),
		requireMFA, actorRoles,
		adminH.DeleteWorkflow)

	v1.Post("/policies", auth.Require(auth.PermPolicyEdit, rbacResolver), requireMFA, actorRoles, adminH.CreatePolicy)
	v1.Get("/policies", adminH.ListPolicies)
	v1.Get("/policies/:id", adminH.GetPolicy)
	v1.Put("/policies/:id", auth.Require(auth.PermPolicyEdit, rbacResolver), requireMFA, actorRoles, adminH.UpdatePolicy)
	v1.Delete("/policies/:id", auth.Require(auth.PermPolicyEdit, rbacResolver), requireMFA, actorRoles, adminH.DeletePolicy)

	// R-follow-up #2 (api#121) — platform_settings admin surface.
	// All three routes gated by policy.edit per §2 lock; broader
	// settings surface gets its own dedicated permission later.
	platformSettingsH := handlers.NewPlatformSettings(settingsSvc)
	v1.Get("/platform-settings",
		auth.Require(auth.PermPolicyEdit, rbacResolver),
		platformSettingsH.List)
	v1.Get("/platform-settings/:key",
		auth.Require(auth.PermPolicyEdit, rbacResolver),
		platformSettingsH.Get)
	v1.Put("/platform-settings/:key",
		auth.Require(auth.PermPolicyEdit, rbacResolver), requireMFA,
		platformSettingsH.Put)

	// Canonical permission catalog. Read by the Roles admin UI to
	// hydrate its permission picker, replacing the interim "union of
	// permissions across existing roles" client-side discovery
	// (ui#6). Cacheable for the api binary's lifetime — the catalog
	// is a compile-time package value (auth.Catalog).
	v1.Get("/permissions", permissionsH.List)

	// Audit log — read-only over the append-only audit_events table
	// (NFR-07). Gated by `audit.read`. Global role.edit, user_role.edit
	// or team.edit holders see every event; other readers see their own
	// events and the whole trail of a request they can read.
	// Filters: actor / action / resource / correlation_id / since /
	// until / limit.
	auditH := handlers.NewAudit(auditRepo, localUsersRepoInApp, agentRepo).WithReaderScope(rbacResolver, requestsH)
	v1.Get("/audit-events", auth.Require(auth.PermAuditRead, rbacResolver), auditH.List)

	// Tenancy admin — projects + environments. Pre-existed in the
	// schema (BRD §17, migration 0001) without an HTTP surface; this
	// wires admin CRUD so the UI can manage them. Projects use a
	// soft-delete (archive via status flip); environments hard-delete.
	// Write surfaces gated on team.edit (API-04): project + environment
	// lifecycle is tenancy administration. Reads stay open (the UI
	// hydrates without a session gate on GETs, per the v1 posture);
	// only mutations require the permission.
	v1.Post("/projects", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.CreateProject)
	v1.Get("/projects", tenancyH.ListProjects)
	v1.Get("/projects/:id", tenancyH.GetProject)
	v1.Put("/projects/:id/status", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.UpdateProjectStatus)
	v1.Put("/projects/:id/team", auth.Require(auth.PermTeamEdit, rbacResolver), requireMFA, actorRoles, tenancyH.SetProjectTeam)
	// Logos: GET follows the project read scope (404 outside it); writes
	// need team.edit like the other project writes.
	v1.Get("/projects/:id/logo", tenancyH.GetProjectLogo)
	v1.Put("/projects/:id/logo", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.PutProjectLogo)
	v1.Delete("/projects/:id/logo", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.DeleteProjectLogo)
	v1.Get("/projects/:id/environments", tenancyH.ListEnvironmentsForProject)

	// Project ↔ secret bindings (multi-tenancy, api#43 Slice A). The
	// WRITE handlers (Bind / Update / Unbind) self-gate on a SCOPED
	// integration.bind covering the project (API-04) — a global grant, a
	// project_id grant, or a team_id grant expanded through the subtree.
	// The check is inside the handler (not an auth.Require route
	// middleware) because integration.bind is scope-bearing and needs
	// the team-aware resolver. List stays read-filtered by project scope.
	v1.Post("/projects/:id/secrets", projectSecretsH.Bind)
	v1.Get("/projects/:id/secrets", projectSecretsH.List)
	v1.Put("/projects/:id/secrets/:secret_id", projectSecretsH.Update)
	v1.Delete("/projects/:id/secrets/:secret_id", projectSecretsH.Unbind)

	// Slice D (api#43): caller-scoped projection used by the UI
	// project switcher.
	v1.Get("/users/me", meH.GetMe)
	v1.Get("/users/me/projects", meH.ListProjects)

	// Slice L4 — dev-facing per-env endpoints.
	v1.Get("/projects/:id/environments/:env_id/secrets", devSecretsH.ListEnvSecrets)
	v1.Post("/projects/:id/environments/:env_id/request",
		auth.Require(auth.PermSecretRequest, rbacResolver), devSecretsH.SubmitEnvRequest)

	// Agent key rotation, admin side (skills#116): a one-time rotation
	// token, behind agent.mint AND a fresh second factor.
	v1.Post("/admin/agents/:id/key-rotation",
		auth.Require(auth.PermAgentMint, rbacResolver), requireMFA, agentsH.RequestKeyRotation)

	// Sign-in providers and the install's public address, set from the
	// console (api#267). A global auth.sso.edit for every route, and a
	// fresh second factor for every write: whoever holds it decides who
	// can sign in.
	ssoSvc, err := services.NewSSOService(storage.NewSSOStore(pool), roleRepo, km, cfg.PublicURL, cfg.OIDCIssuer, cfg.Env == ModeDev)
	if err != nil {
		logger.Error("sign-in settings", "error", err)
		os.Exit(1)
	}
	ssoH := handlers.NewSSO(ssoSvc, auditRepo)
	ssoEdit := auth.Require(auth.PermAuthSSOEdit, rbacResolver)
	v1.Get("/sso/providers", ssoEdit, ssoH.ListProviders)
	v1.Post("/sso/providers", ssoEdit, requireMFA, ssoH.CreateProvider)
	v1.Get("/sso/providers/:id", ssoEdit, ssoH.GetProvider)
	v1.Put("/sso/providers/:id", ssoEdit, requireMFA, ssoH.UpdateProvider)
	v1.Put("/sso/providers/:id/secret", ssoEdit, requireMFA, ssoH.SetSecret)
	v1.Post("/sso/providers/:id/enable", ssoEdit, requireMFA, ssoH.Enable)
	v1.Post("/sso/providers/:id/disable", ssoEdit, requireMFA, ssoH.Disable)
	v1.Delete("/sso/providers/:id", ssoEdit, requireMFA, ssoH.DeleteProvider)
	v1.Get("/sso/settings", ssoEdit, ssoH.GetSettings)
	v1.Put("/sso/settings", ssoEdit, requireMFA, ssoH.UpdateSettings)

	// Signing in with those providers (api#267 part 2). Start, callback
	// and the provider list are public (publicV1Paths) and rate-limited
	// like the env-var OIDC routes; connecting and disconnecting an
	// account need a fresh second factor.
	ssoSignIn := services.NewSSOSignIn(ssoSvc, storage.NewSSOStore(pool), storage.NewUserIdentities(pool),
		localUsersRepoInApp, sessionSvc, auditRepo, rdb)
	meH.WithPasswordLookup(ssoSignIn)
	ssoSignInH := handlers.NewSSOSignIn(ssoSignIn, ssoSvc, cfg.OIDCIssuer != "", cookieMode)
	ssoLimit := func(name string, limit int) fiber.Handler {
		return middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: name, Bucket: middleware.ByIP(), Limit: limit, Window: 60 * time.Second,
		})
	}
	v1.Get("/auth/providers", ssoLimit("auth:providers", 120), ssoSignInH.Providers)
	v1.Get("/auth/sso/:type/start", ssoLimit("auth:sso:start", 30), ssoSignInH.Start)
	v1.Get("/auth/sso/:type/callback", ssoLimit("auth:sso:callback", 60), ssoSignInH.Callback)
	v1.Post("/auth/sso/:type/connect", requireMFA, ssoSignInH.Connect)
	v1.Post("/auth/sso/:type/finish", ssoSignInH.Finish)
	v1.Post("/sso/providers/:id/test", ssoEdit, requireMFA, ssoSignInH.Test)
	v1.Get("/users/me/identities", ssoSignInH.Identities)
	v1.Delete("/users/me/identities/:type", requireMFA, ssoSignInH.Unlink)

	// Device authorization grant (api#374, RFC 8628). A headless client
	// such as the MCP server cannot complete the browser handshake that
	// produces `sb_session`, and there is no user-level API token by
	// design (api#191). This flow ends with such a client holding an
	// ordinary session, so revocation, logout and expiry keep working.
	//
	// start and token are public (see publicV1Paths in routes.go) and
	// carry the device code as their credential. The two routes a
	// person uses stay behind the session gate, so approval happens
	// where login and MFA already apply.
	deviceAuthPolicy := services.DefaultDeviceAuthPolicy()
	if cfg.PublicURL != "" {
		deviceAuthPolicy.VerificationURI = strings.TrimRight(cfg.PublicURL, "/") + "/device"
	}
	deviceAuthSvc := services.NewDeviceAuthService(
		storage.NewDeviceAuthorizations(pool),
		sessionSvc,
		auditRepo,
	).WithPolicy(deviceAuthPolicy).WithLimiter(rdb)
	deviceAuthH := handlers.NewDeviceAuth(deviceAuthSvc)
	// The per-IP limits here sit in front of the per-account limit the
	// service applies to code lookup. Token polling is allowed a higher
	// ceiling because a well-behaved client polls on an interval the
	// server itself dictates.
	v1.Post("/auth/device/start",
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "auth:device:start", Bucket: middleware.ByIP(),
			Limit: 20, Window: 60 * time.Second,
		}),
		deviceAuthH.Start,
	)
	v1.Post("/auth/device/token",
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "auth:device:token", Bucket: middleware.ByIP(),
			Limit: 120, Window: 60 * time.Second,
		}),
		deviceAuthH.Token,
	)
	v1.Get("/auth/device", deviceAuthH.Lookup)
	// Granting a headless client access to act as you is a Tier-2
	// action: it hands over a credential that outlives the browser
	// tab, so it needs fresh MFA the same way a reveal does.
	v1.Post("/auth/device/decide", requireMFA, deviceAuthH.Decide)

	// Pre-launch triage (item 2): direct-reveal auto-approves and enqueues
	// a read of a live value, so the SUBMIT is itself a Tier-2 action and
	// now requires fresh MFA, not just the value pickup downstream.
	v1.Post("/projects/:id/environments/:env_id/direct-reveal",
		auth.Require(auth.PermSecretRevealDirect, rbacResolver),
		requireMFA,
		devSecretsH.DirectReveal)

	// MFA self-service (/users/me/mfa/*) and step-up (/auth/mfa/*).
	// The chains live in mfa_routes.go so the route tests drive the
	// exact wiring main uses.
	registerMFARoutes(v1, mfaRouteDeps{
		factors:    mfaH,
		verify:     authMFAH,
		stepUp:     sessionSvc,
		enrollment: mfaVerifySvc,
		rdb:        rdb,
		logger:     logger,
	})

	v1.Post("/environments", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.CreateEnvironment)
	v1.Get("/environments", tenancyH.ListEnvironments)
	v1.Get("/environments/:id", tenancyH.GetEnvironment)
	v1.Put("/environments/:id", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.UpdateEnvironment)
	v1.Delete("/environments/:id", auth.Require(auth.PermTeamEdit, rbacResolver), tenancyH.DeleteEnvironment)

	// Teams admin (api#43-followup). N-level hierarchy via
	// parent_team_id. Membership is structural-only; role grants on a
	// team_id scope expand to the subtree via auth.EffectiveTeamAccess
	// (lands in a follow-up PR).
	v1.Post("/teams", auth.Require(auth.PermTeamEdit, rbacResolver), requireMFA, actorRoles, teamsH.Create)
	v1.Get("/teams", teamsH.List)
	v1.Get("/teams/:id", teamsH.Get)
	v1.Put("/teams/:id", auth.Require(auth.PermTeamEdit, rbacResolver), requireMFA, actorRoles, teamsH.Update)
	v1.Put("/teams/:id/status", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.UpdateStatus)
	v1.Delete("/teams/:id", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.Delete)
	v1.Get("/teams/:id/logo", teamsH.GetTeamLogo)
	v1.Put("/teams/:id/logo", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.PutTeamLogo)
	v1.Delete("/teams/:id/logo", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.DeleteTeamLogo)
	v1.Post("/teams/:id/members", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.AddMember)
	v1.Get("/teams/:id/members", teamsH.ListMembers)
	v1.Delete("/teams/:id/members/:user_id", auth.Require(auth.PermTeamEdit, rbacResolver), teamsH.RemoveMember)

	// Patch-request lifecycle. Plaintext values arrive only via
	// POST /requests, are envelope-encrypted by WrapService before
	// touching Postgres, and never appear in responses.
	// Tier-2 step-up gate for the request lifecycle (approve / reject /
	// verify / reveal-wrap). The shared `requireMFA` instance is defined
	// above, near the direct-reveal submit. It 401s with
	// `WWW-Authenticate: step-up max_age=900 acr_values=mfa` when
	// `last_mfa_at` is older than the session policy's StepUpTTL, returns
	// 412 mfa_enrollment_required when the user has zero factors, and
	// fails closed when the session was never MFA-stamped.
	//
	// Registration ORDER is load-bearing (literal paths before :id) —
	// see requestRoutes.register, which owns that invariant and is
	// pinned by cmd/api/routes_test.go.
	requestRoutes{
		submit:     hs(requestsH.Submit),
		submitRead: hs(requestsH.SubmitRead),
		list:       hs(requestsH.List),
		get:        hs(requestsH.Get),
		// API-01: approve/reject now REQUIRE secret.approve (mirrors the
		// cross-team fill/refuse gating) AND derive the acting approver
		// from the session, never a body field. auth.Require runs before
		// requireMFA so a caller lacking the permission gets 403 without
		// being prompted for step-up.
		approve: hs(auth.Require(auth.PermSecretApprove, rbacResolver), requireMFA, requestsH.Approve),
		reject:  hs(auth.Require(auth.PermSecretApprove, rbacResolver), requireMFA, requestsH.Reject),
		cancel:  hs(requestsH.Cancel),

		// Slice N3 — cross-team flow.
		inbox:      hs(crossTeamH.Inbox),
		inboxCount: hs(crossTeamH.InboxCount),
		crossTeamSubmit: hs(
			auth.Require(auth.PermSecretRequest, rbacResolver),
			crossTeamH.Submit,
		),
		// Pre-launch triage (item 3): the value-provider path is Tier-2.
		// Fill submits a secret value; refuse transitions the request as
		// the provider. Both now require fresh MFA on top of the
		// secret.value.provide permission.
		fill: hs(
			auth.Require(auth.PermSecretValueProvide, rbacResolver),
			requireMFA,
			crossTeamH.Fill,
		),
		refuse: hs(
			auth.Require(auth.PermSecretValueProvide, rbacResolver),
			requireMFA,
			crossTeamH.Refuse,
		),
		// API-N-01: verify needs a lane permission. The route gate
		// refuses callers holding neither secret.approve nor
		// secret.security.approve (before step-up, like approve/reject);
		// VerifyCrossTeam then checks the exact lane the body names
		// against the caller's grants on the request's source project.
		verify: hs(
			auth.RequireAnyOf(rbacResolver, auth.PermSecretApprove, auth.PermSecretSecurityApprove),
			requireMFA,
			crossTeamH.Verify,
		),
	}.register(v1)

	// bySessionBucket keys a rate-limit bucket on the authenticated
	// session identity (falling back to per-IP for anonymous probes). It
	// replaces the earlier ByQueryUserID bucket that keyed on the
	// spoofable `user_id` query param — an attacker could rotate that
	// value to sidestep the per-user budget while probing another user's
	// wraps (API-02). The same closure feeds the reveal-session limiter
	// below.
	bySessionBucket := func(c fiber.Ctx) (string, bool) {
		if u, ok := auth.IdentityFromContext(c.Context()); ok && u != "" {
			return "user:" + u, true
		}
		ip := c.IP()
		if ip == "" {
			return "", false
		}
		return "anon:" + ip, true
	}

	// Value-free wrap summaries for the request detail page. Lets the
	// UI render the Wraps card (one row per key with a ready/consumed
	// pill) without ever fetching plaintext until the user clicks
	// Reveal. Identity comes from the session, same as the retrieval
	// endpoint.
	v1.Get("/requests/:id/wraps", requestsH.ListWraps)

	// User-bound wrap retrieval for the read flow. The retrieving user is
	// the authenticated session identity — the handler ignores any
	// `user_id` query param (API-02). Service-layer enforces
	// requester==identity + request.type=read.
	//
	// Rate limit per architect Q7 (Slice A1): 20 / 60s per session
	// identity (or per IP for anonymous probes). The wrap is single-shot
	// at the service layer; the rate limit blunts pre-approval probing
	// and brute-discovery of wrap IDs against the 404/410/200 oracle.
	v1.Get("/requests/:id/wraps/:wrap_id",
		// Slice D Tier 2: reveal requires fresh MFA. The wrap is
		// single-shot at the service layer; gating step-up here means
		// a stolen cookie can't burn a wrap unless it also carries
		// fresh MFA proof.
		//
		// requireMFA runs BEFORE the rate limiter (same fix as the
		// reveal-session open route): a step-up retry must not consume
		// the retrieve budget. The limiter then blunts brute-discovery
		// of wrap IDs against the 404/410/200 oracle by a caller who
		// already holds fresh MFA.
		requireMFA,
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "wrap:retrieve", Bucket: bySessionBucket,
			Limit: 20, Window: 60 * time.Second,
		}),
		requestsH.RetrieveWrap,
	)

	// Slice M2 — bulk reveal sessions. Open + Expire require fresh MFA
	// (same Tier-2 gate as the single-wrap reveal path); ListActive is
	// session-auth only because it returns value-free summaries only.
	//
	// requireMFA runs BEFORE the rate limiter: a step-up retry (401
	// step_up_required while the user gets fresh MFA) must NOT consume
	// the open budget, otherwise the natural MFA retry flow trips 429
	// before the user can complete a single reveal (QA P2, 2026-08-11).
	// The limiter then blunts a stolen-cookie-WITH-fresh-MFA attacker
	// from burning through every approved request the user has open.
	// Budget is 30/60s for headroom on the remaining non-2xx opens
	// (e.g. a 410 re-open of an already-consumed request still counts).
	// Keyed on the session identity via the shared bySessionBucket
	// defined above.
	v1.Post("/reveal-sessions",
		requireMFA,
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "reveal-session:open", Bucket: bySessionBucket,
			Limit: 30, Window: 60 * time.Second,
		}),
		revealSessionsH.Open,
	)
	v1.Get("/reveal-sessions/me/active", revealSessionsH.ListActive)
	v1.Post("/reveal-sessions/:id/expire", revealSessionsH.Expire)

	// History of the removed control-plane Argo CD poller, read-only
	// and labelled context only. No other gitops or Argo CD route exists.
	v1.Get("/requests/:id/gitops", gitopsHistoryH.GetRequestObservations)

	// EPIC P (Provider Connections) — admin CRUD + bindings + the
	// developer dropdown. Shared GET /provider-connections branches
	// on query string: admin path requires integration.edit, dropdown
	// path requires secret.request scoped to (project, env).
	pcH := handlers.NewProviderConnections(pcSvc, jobSvc, rdb, rbacResolver, environmentRepo)
	v1.Post("/provider-connections", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.Create)
	v1.Get("/provider-connections/:id", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.Get)
	v1.Put("/provider-connections/:id", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.Update)
	v1.Delete("/provider-connections/:id", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.Delete)
	v1.Post("/provider-connections/:id/discover-now", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.DiscoverNow)
	// Agent Onboarding MVP (api#178): admin mints a one-time enrollment
	// token for this connection. Session-gated + agent.mint — NOT under
	// the /api/v1/agents/ session-exempt prefix, so the global session
	// gate + this explicit permission both apply.
	v1.Post("/provider-connections/:id/agent-enrollment-token", auth.Require(auth.PermAgentMint, rbacResolver), agentsH.GenerateEnrollmentToken)
	// Provider-scoped agent list (api#179), for the UI connection → Agents
	// tab. Session-gated + agent.list.
	v1.Get("/provider-connections/:id/agents", auth.Require(auth.PermAgentList, rbacResolver), agentsH.ListAgentsForConnection)
	v1.Post("/provider-connections/:id/bindings", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.CreateBinding)
	v1.Get("/provider-connections/:id/bindings", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.ListBindings)
	v1.Delete("/provider-connection-bindings/:binding_id", auth.Require(auth.PermIntegrationEdit, rbacResolver), pcH.DeleteBinding)
	// Shared GET — handler does inline auth branching on query string.
	// 4-way per §4: admin list / dropdown / binder picker / 400
	// project_id_required / 400 environment_id_required.
	v1.Get("/provider-connections", pcH.ListOrDropdown)

	// EPIC Q (api#101) — project-anchored scoped binding routes. URL
	// hierarchy expresses the §3 mental model: scoped binding is
	// project-ownership work, not platform registry administration.
	// The existing admin routes above stay on integration.edit;
	// these are integration.bind scoped to (project, env) (handler
	// runs the locked 7-gate / 3-gate chains inline).
	pcbH := handlers.NewProjectProviderConnectionBindings(pcSvc).
		WithReadScope(rbacResolver, teamScopeResolver) // API-N-04
	v1.Post("/projects/:projectID/provider-connection-bindings", pcbH.Create)
	v1.Get("/projects/:projectID/provider-connection-bindings", pcbH.List)
	v1.Delete("/projects/:projectID/provider-connection-bindings/:bindingID", pcbH.Delete)

	// EPIC R (api#108) — project-anchored scoped policy.author routes.
	// URL hierarchy expresses the §3 mental model: scoped policy
	// authoring is project-ownership work, not platform policy
	// administration. The existing /policies admin routes stay on
	// policy.edit; these are policy.author scoped to projectID (handler
	// runs the locked 6/8/5-gate chains inline through the service's
	// *ForScopedAuthor methods).
	// R-follow-up #5 slice 1c (api#135) — policy rule history service.
	// Pure compute over audit + workflow repos + the shared actor
	// display resolver. Shared across the three URL families
	// (project / team / admin) via WithHistory below.
	policyHistorySvc := services.NewPolicyHistoryService(
		auditRepo, workflowRepo, localUsersRepoInApp, agentRepo,
	)
	adminH.WithHistory(policyHistorySvc)
	// Admin history view — `policy.edit` only. Mounted alongside the
	// existing /policies admin routes so RBAC + URL family stay
	// consistent. Per §4 C2/C4 the handler's existence check uses the
	// audit chain (not policyRepo.Get) so admins retain forensic
	// visibility for deleted rules.
	v1.Get("/policies/:ruleID/history",
		auth.Require(auth.PermPolicyEdit, rbacResolver), adminH.PolicyHistory)

	pprH := handlers.NewProjectPolicyRules(policyEng, policyRepo, settingsSvc).
		WithHistory(policyHistorySvc, auditRepo).
		WithReadScope(rbacResolver, teamScopeResolver) // API-N-04
	// Policy-rule writes check their scope inside the service, which
	// audits the denial, so the step-up only stops a caller who could
	// pass that check.
	policyRuleStepUp := auth.RequireWhen(auth.Holds(auth.PermPolicyAuthor, rbacResolver), requireMFA)
	v1.Post("/projects/:projectID/policy-rules", policyRuleStepUp, actorRoles, pprH.Create)
	v1.Get("/projects/:projectID/policy-rules", pprH.List)
	v1.Get("/projects/:projectID/policy-rules/:ruleID", pprH.Get)
	v1.Put("/projects/:projectID/policy-rules/:ruleID", policyRuleStepUp, actorRoles, pprH.Update)
	v1.Delete("/projects/:projectID/policy-rules/:ruleID", policyRuleStepUp, actorRoles, pprH.Delete)
	// R-follow-up #5 slice 1c — project-anchored history view.
	v1.Get("/projects/:projectID/policy-rules/:ruleID/history", pprH.History)

	// R-follow-up #3 (api#126) — team-anchored scoped policy.author
	// routes. Mirror of the project family above; both share the same
	// envelope contract via mapPolicyServiceErr (shared codes) +
	// mapTeamPolicyServiceErr (team-specific codes). The team scope's
	// coverage gate (requireTeamPolicyScope) runs inline in each
	// handler — NOT middleware — so denial emits the same audit +
	// counter signal as the rest of the gate chain.
	tprH := handlers.NewTeamPolicyRules(policyEng, policyRepo, settingsSvc).
		WithHistory(policyHistorySvc, auditRepo)
	v1.Post("/teams/:teamID/policy-rules", policyRuleStepUp, actorRoles, tprH.Create)
	v1.Get("/teams/:teamID/policy-rules", tprH.List)
	v1.Get("/teams/:teamID/policy-rules/:ruleID", tprH.Get)
	v1.Put("/teams/:teamID/policy-rules/:ruleID", policyRuleStepUp, actorRoles, tprH.Update)
	v1.Delete("/teams/:teamID/policy-rules/:ruleID", policyRuleStepUp, actorRoles, tprH.Delete)
	// R-follow-up #5 slice 1c — team-anchored history view.
	v1.Get("/teams/:teamID/policy-rules/:ruleID/history", tprH.History)

	// R-follow-up #3 — small /me coverage endpoint for the SPA
	// sidebar + canAuthorTeamPolicy capability helper.
	patcH := handlers.NewPolicyAuthorTeamCoverage(rbacResolver, teamScopeResolver)
	v1.Get("/users/me/policy-author-team-coverage", patcH.Get)

	// Discovery surface. Admins search the cache via GET; the agent's
	// DiscoverExecutor upserts batches via the bulk endpoint (under
	// the AgentAuth group further down).
	v1.Get("/secrets", secretsH.List)
	v1.Get("/secrets/:id", secretsH.Get)

	// Gateway registry (api#293). Machine routes under the
	// session-exempt /api/v1/gateways/ prefix: E1 enroll first (its
	// token is its authentication, per-IP rate limited like login), then
	// the GatewayAuth group, rate limited AFTER auth on the
	// authenticated Gateway id. Admin routes under /admin/gateways stay
	// behind the session gate, each with a gateway.* permission and a
	// fresh second factor on every write.
	gatewaySvc := services.NewGatewayService(storage.NewGateways(pool), auditRepo, rdb).
		WithDiscoveryLeaseTTL(cfg.GatewayDiscoveryLeaseTTL)
	gatewaysH := handlers.NewGateways(gatewaySvc, cfg.Env != ModeDev).WithObservations(observationSvc).
		WithBindScope(rbacResolver, teamScopeResolver)
	// E4 to E7 fail closed: without Redis the limiter answers 503,
	// which the Gateway client treats as transient and backs off on,
	// instead of letting an unbounded claim or result rate through.
	gatewayLimit := func(name string, limit int) fiber.Handler {
		return middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: name, Bucket: middleware.ByAuthenticatedGateway(), Limit: limit, Window: 60 * time.Second,
			FailClosed: true,
		})
	}
	gatewayMachineRoutes{
		auth: middleware.GatewayAuth(gatewaySvc),
		enroll: hs(
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "gateway:enroll", Bucket: middleware.ByIP(), Limit: 10, Window: 60 * time.Second,
			}),
			middleware.BodyLimit(4<<10),
			gatewaysH.Enroll,
		),
		heartbeat: hs(
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "gateway:heartbeat", Bucket: middleware.ByAuthenticatedGateway(), Limit: 1200, Window: 60 * time.Second,
			}),
			middleware.BodyLimit(64<<10),
			gatewaysH.Heartbeat,
		),
		catalog: hs(
			middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
				Name: "gateway:catalog", Bucket: middleware.ByAuthenticatedGateway(), Limit: 120, Window: 60 * time.Second,
			}),
			middleware.BodyLimit(64<<10),
			gatewaysH.Catalog,
		),
		// E4 to E7 (api#294), rate limited after GatewayAuth on the
		// authenticated Gateway, failing closed: claim allows 200
		// replicas polling every 5s; the others are per task and far
		// below it.
		claim:   hs(gatewayLimit("gateway:claim", 2400), middleware.BodyLimit(4<<10), gatewaysH.Claim),
		lease:   hs(gatewayLimit("gateway:lease", 1200), middleware.BodyLimit(4<<10), gatewaysH.RenewLease),
		release: hs(gatewayLimit("gateway:release", 1200), middleware.BodyLimit(4<<10), gatewaysH.Release),
		result:  hs(gatewayLimit("gateway:result", 1200), middleware.BodyLimit(64<<10), gatewaysH.Result),
		// E8 and E9 (api#308): 60 uploads and 600 snapshot reads per
		// minute per Gateway, after auth. The upload has its own 2 MiB
		// limit answering catalog_too_large (the server-wide fiber limit,
		// 4 MiB by default, is above it).
		discovery: hs(gatewayLimit("gateway:discovery", 60),
			middleware.BodyLimitCode(services.GatewayDiscoveryBodyLimit, "catalog_too_large"), gatewaysH.Discovery),
		snapshot: hs(gatewayLimit("gateway:snapshot", 600), middleware.BodyLimit(0), gatewaysH.Snapshot),
	}.register(v1)

	gatewayMint := auth.Require(auth.PermGatewayMint, rbacResolver)
	gatewayRevoke := auth.Require(auth.PermGatewayRevoke, rbacResolver)
	gatewayList := auth.Require(auth.PermGatewayList, rbacResolver)
	gatewayBind := auth.Require(auth.PermGatewayBind, rbacResolver)
	// api#312: a refused bind, approve, delete or re-confirm is audited
	// as denied with an error kind and path ids only. It runs before the
	// permission and step-up guards so it sees their refusals too.
	denied := func(action string, ids handlers.GatewayDenyPathIDs) fiber.Handler {
		return handlers.AuditGatewayDenied(auditRepo, rdb, action, ids)
	}
	v1.Post("/admin/gateways", gatewayMint, requireMFA, gatewaysH.AdminCreate)
	v1.Get("/admin/gateways", gatewayList, gatewaysH.AdminList)
	v1.Get("/admin/gateways/:id", gatewayList, gatewaysH.AdminGet)
	v1.Post("/admin/gateways/:id/enrollment-token", gatewayMint, requireMFA, gatewaysH.AdminMintToken)
	v1.Post("/admin/gateways/:id/revoke", gatewayRevoke, requireMFA, gatewaysH.AdminRevoke)
	v1.Post("/admin/gateways/:id/connectors/:cid/approve", denied("gateway.connector.approved", handlers.GatewayDenyApprove),
		gatewayBind, requireMFA, gatewaysH.AdminApproveConnector)
	// api#312: a platform admin accepts the identity the Gateway now
	// advertises for an identity_changed target, which resumes its
	// bindings.
	v1.Post("/admin/gateways/:id/connectors/:cid/targets/:tid/confirm-identity",
		denied("gateway.target.identity_confirmed", handlers.GatewayDenyConfirm),
		gatewayBind, requireMFA, gatewaysH.AdminConfirmTargetIdentity)
	v1.Post("/admin/gateway-enrollment-tokens/:id/revoke", gatewayMint, requireMFA, gatewaysH.AdminRevokeToken)
	// api#308: binding takes global or team-scoped gateway.bind; the
	// service applies the team, production and visibility rules.
	gatewayBindScoped := auth.RequireGatewayBind(rbacResolver)
	v1.Post("/admin/gateway-bindings", denied("gateway.binding.create", handlers.GatewayDenyBind),
		gatewayBindScoped, requireMFA, gatewaysH.AdminCreateBinding)
	// api#308 (A1): the console catalog read, team-filtered on the
	// server. Outside /admin because team-scoped admins use it (D7).
	v1.Get("/gateway-catalog", gatewaysH.CatalogRead)
	// api#308 (A2): the AppProject to team mapping, platform admins only.
	v1.Get("/admin/gateways/:id/connectors/:cid/project-teams", gatewayList, gatewaysH.AdminGetProjectTeams)
	v1.Put("/admin/gateways/:id/connectors/:cid/project-teams",
		denied("gateway.connector.project_mapping_changed", handlers.GatewayDenyMapping),
		gatewayBind, requireMFA, gatewaysH.AdminPutProjectTeams)
	// api#298: the binding list and the observation source are metadata
	// (no credential), so gateway.list reads them; every write stays on
	// gateway.bind with a fresh second factor.
	v1.Get("/admin/gateway-bindings", gatewayList, gatewaysH.AdminListBindings)
	// Same gate and team filter idea as the catalog: the handler reads
	// the caller's scope, so a team-scoped admin sees its own projects'
	// bindings and why they are suspended.
	v1.Get("/gateway-bindings", gatewaysH.BindingsRead)
	v1.Delete("/admin/gateway-bindings/:id", denied("gateway.binding.delete", handlers.GatewayDenyDelete),
		gatewayBindScoped, requireMFA, gatewaysH.AdminDeleteBinding)
	// api#294: disable or re-enable, a Gateway's tasks, and an
	// environment's observation source (design section 9 permissions).
	v1.Put("/admin/gateways/:id/enabled", gatewayRevoke, requireMFA, gatewaysH.AdminSetEnabled)
	v1.Get("/admin/gateways/:id/tasks", gatewayList, gatewaysH.AdminTasks)
	v1.Get("/admin/environments/:id/observation-source", gatewayList, gatewaysH.AdminGetObservationSource)
	v1.Put("/admin/environments/:id/observation-source", gatewayBind, requireMFA, gatewaysH.AdminSetObservationSource)
	// The request page's Gateway evidence, behind the GET /requests/:id
	// read check.
	v1.Get("/requests/:id/observations", requestsH.Observations)

	// Agent-side endpoints. The `/agents/:id` sub-group is gated by
	// the AgentAuth middleware which validates X-Agent-Secret and
	// stashes the authenticated agent ID in the request context.
	// Handlers downstream simply read it via middleware.AgentIDFromContext.
	agentRoutes := v1.Group("/agents/:id", middleware.AgentAuth(agentSvc))
	// Heartbeat rate limit per architect Q7: 6 / 60s per-agent. The
	// limiter sits AFTER AgentAuth so the bucket key is the agent
	// UUID (authenticated). Using the path id pre-auth would let an
	// unauthenticated spammer burn through the bucket on a single
	// agent — post-auth keeps the bucket tied to the authenticated
	// actor.
	agentRoutes.Post("/heartbeat",
		middleware.RateLimit(rdb, logger, middleware.RateLimitConfig{
			Name: "agent:heartbeat", Bucket: middleware.ByPathAgentID(),
			Limit: 6, Window: 60 * time.Second,
		}),
		agentsH.Heartbeat,
	)
	// There is no route that sets an agent's public key (skills#116):
	// it is bound at enrollment and changes only through the key
	// rotation routes above.
	agentRoutes.Post("/jobs/claim", jobsH.Claim)
	agentRoutes.Post("/jobs/:job/complete", jobsH.Complete)
	// Single-shot wrap retrieval. RetrieveWrap requires the owning
	// access_request to be in approved status; the wrap is consumed
	// on success (concurrent racers see ErrAlreadyConsumed → HTTP 410).
	agentRoutes.Get("/wraps/:wrap_id", wrapsH.Retrieve)
	// Agent-side wrap CREATION for the read flow: after the agent
	// fetches a value via core/providers.GetValue, it POSTs each key's
	// plaintext here so the CP envelope-encrypts and persists. The
	// requester later retrieves through the user-bound endpoint.
	// Accepts either base64 plaintext (legacy) or a wire-envelope
	// shape (Piece 8b) — the body shape itself selects the path.
	agentRoutes.Post("/wraps", wrapsH.Create)
	// Wire-envelope DEK issuance (Piece 8b). The agent calls this
	// FIRST when it has plaintext to send back to CP, uses the
	// returned plaintext key to AES-GCM-encrypt the value locally,
	// then POSTs the resulting ciphertext + the round-tripped
	// dek_ciphertext to /wraps. Plaintext never on the wire.
	agentRoutes.Post("/dek", wrapsH.IssueDEK)
	// Agent-side discovery upload. The agent's DiscoverExecutor calls
	// core/providers.ListMetadata against the configured provider and
	// POSTs the batch here; CP upserts into the secrets cache.
	agentRoutes.Post("/secrets/bulk", secretsH.BulkUpsert)

	return app
}

// bootstrapAdminGrant idempotently ensures the configured
// `BootstrapAdminUserID` holds the seed `admin` role. Runs once at
// boot:
//
//   - If ANY admin grant already exists in user_roles, log + return.
//   - Else: insert one (user_id, admin_role_id, scope={}) row.
//
// Identity is opaque text (matches the future OIDC `sub` claim). No
// password material is involved — this is purely the assignment side.
// The login + password flow lands as slice 7.
func bootstrapAdminGrant(ctx context.Context, pool *storage.Pool, userID string, logger *slog.Logger) error {
	roles := storage.NewRoles(pool)
	userRoles := storage.NewUserRoles(pool)

	adminRole, err := roles.GetByName(ctx, "admin")
	if err != nil {
		return errors.New("bootstrap: seed `admin` role missing — was migration 0005 applied?")
	}

	existing, err := userRoles.ListByRole(ctx, adminRole.ID)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		logger.Info("bootstrap admin already assigned (idempotent skip)",
			"existing_count", len(existing))
		return nil
	}

	grant := &storage.UserRole{
		UserID: userID,
		RoleID: adminRole.ID,
		Scope:  map[string]any{}, // global
	}
	if err := userRoles.Grant(ctx, grant); err != nil {
		return err
	}
	logger.Info("bootstrap admin assignment created",
		"user_id", userID,
		"role", "admin",
		"scope", "global")
	return nil
}

// logRetiredEnv notes the retired settings that are still set, one line
// per reason (retiredEnv). It logs the names only, never the values.
func logRetiredEnv(logger *slog.Logger, set []string) {
	if len(set) == 0 {
		return
	}
	var notes []string
	byNote := map[string][]string{}
	for _, r := range retiredEnv {
		if !slices.Contains(set, r.name) {
			continue
		}
		if _, ok := byNote[r.note]; !ok {
			notes = append(notes, r.note)
		}
		byNote[r.note] = append(byNote[r.note], r.name)
	}
	for _, note := range notes {
		logger.Info("settings no longer used can be removed: "+note, "env", byNote[note])
	}
}
