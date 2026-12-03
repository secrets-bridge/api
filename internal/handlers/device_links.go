package handlers

import (
	"context"
	"errors"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/secrets-bridge/api/internal/auth"
	"github.com/secrets-bridge/api/internal/middleware"
	"github.com/secrets-bridge/api/internal/services"
)

// PublicURLSource tells the console which address to put in the QR
// code (the install's public address), never a request header.
type PublicURLSource interface {
	PublicURL(ctx context.Context) (string, string, error)
}

// DeviceLinks serves "Link a phone" (api#353).
type DeviceLinks struct {
	svc        *services.DeviceLinkService
	publicURL  PublicURLSource
	cookieMode CookieMode
}

// NewDeviceLinks binds the handler.
func NewDeviceLinks(svc *services.DeviceLinkService, publicURL PublicURLSource, mode CookieMode) *DeviceLinks {
	return &DeviceLinks{svc: svc, publicURL: publicURL, cookieMode: mode}
}

// PairingStartResponse is returned once: the code is not stored in plain.
type PairingStartResponse struct {
	PairingID string `json:"pairing_id"`
	Code      string `json:"code"`
	ServerURL string `json:"server_url"`
	ExpiresAt string `json:"expires_at"`
}

// PairingStatusResponse is what the console polls.
type PairingStatusResponse struct {
	PairingID  string `json:"pairing_id"`
	Status     string `json:"status"`
	DeviceName string `json:"device_name,omitempty"`
	Platform   string `json:"platform,omitempty"`
	MatchCode  string `json:"match_code,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	Expired    bool   `json:"expired"`
}

// DeviceBody is one linked device.
type DeviceBody struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Platform  string `json:"platform"`
	LinkedAt  string `json:"linked_at"`
	ExpiresAt string `json:"expires_at"`
}

const tsLayout = "2006-01-02T15:04:05Z"

func (h *DeviceLinks) userID(c fiber.Ctx) (uuid.UUID, error) {
	sub, ok := auth.IdentityFromContext(c.Context())
	if !ok {
		return uuid.Nil, fiber.NewError(fiber.StatusUnauthorized, "authentication required")
	}
	uid, err := uuid.Parse(sub)
	if err != nil {
		return uuid.Nil, fiber.NewError(fiber.StatusUnprocessableEntity, "identity is not a user id")
	}
	return uid, nil
}

func deviceLinkError(c fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, services.ErrDeviceLinkNotFound):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "pairing_not_found"})
	case errors.Is(err, services.ErrDeviceLinkInput):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_device"})
	default:
		return err
	}
}

// Start handles POST /users/me/devices/pairings.
func (h *DeviceLinks) Start(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	server, _, err := h.publicURL.PublicURL(c.Context())
	if err != nil {
		return err
	}
	if server == "" {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "public_url_not_set"})
	}
	p, err := h.svc.Start(c.Context(), uid)
	if err != nil {
		return err
	}
	return c.Status(fiber.StatusCreated).JSON(PairingStartResponse{
		PairingID: p.Pairing.ID.String(),
		Code:      p.Code,
		ServerURL: server,
		ExpiresAt: p.Pairing.ExpiresAt.UTC().Format(tsLayout),
	})
}

// Get handles GET /users/me/devices/pairings/:id.
func (h *DeviceLinks) Get(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return deviceLinkError(c, services.ErrDeviceLinkNotFound)
	}
	p, err := h.svc.Get(c.Context(), uid, id)
	if err != nil {
		return deviceLinkError(c, err)
	}
	body := PairingStatusResponse{
		PairingID:  p.ID.String(),
		Status:     p.Status,
		DeviceName: p.DeviceName,
		Platform:   p.Platform,
		ExpiresAt:  p.ExpiresAt.UTC().Format(tsLayout),
		Expired:    !p.ExpiresAt.After(time.Now()) && p.Status != "delivered" && p.Status != "cancelled",
	}
	if p.Status == "claimed" || p.Status == "confirmed" {
		body.MatchCode = p.MatchCode
	}
	return c.JSON(body)
}

// Confirm handles POST /users/me/devices/pairings/:id/confirm.
func (h *DeviceLinks) Confirm(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return deviceLinkError(c, services.ErrDeviceLinkNotFound)
	}
	if _, err := h.svc.Confirm(c.Context(), uid, id); err != nil {
		return deviceLinkError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// Cancel handles DELETE /users/me/devices/pairings/:id.
func (h *DeviceLinks) Cancel(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return deviceLinkError(c, services.ErrDeviceLinkNotFound)
	}
	if err := h.svc.Cancel(c.Context(), uid, id); err != nil {
		return deviceLinkError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// List handles GET /users/me/devices.
func (h *DeviceLinks) List(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	devs, err := h.svc.List(c.Context(), uid)
	if err != nil {
		return err
	}
	out := make([]DeviceBody, 0, len(devs))
	for _, d := range devs {
		out = append(out, DeviceBody{
			ID: d.ID.String(), Name: d.Name, Platform: d.Platform,
			LinkedAt:  d.CreatedAt.UTC().Format(tsLayout),
			ExpiresAt: d.SessionExpiresAt.UTC().Format(tsLayout),
		})
	}
	return c.JSON(fiber.Map{"items": out})
}

// Remove handles DELETE /users/me/devices/:id.
func (h *DeviceLinks) Remove(c fiber.Ctx) error {
	uid, err := h.userID(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return deviceLinkError(c, services.ErrDeviceLinkNotFound)
	}
	if err := h.svc.Remove(c.Context(), uid, id); err != nil {
		return deviceLinkError(c, err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// DeviceClaimRequest is the phone's first call, with no session.
type DeviceClaimRequest struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
}

// DeviceClaimResponse gives the phone what it shows and polls with.
type DeviceClaimResponse struct {
	PairingID string `json:"pairing_id"`
	MatchCode string `json:"match_code"`
	PollToken string `json:"poll_token"`
	ExpiresAt string `json:"expires_at"`
}

// Claim handles POST /auth/device/claim (public, rate limited).
func (h *DeviceLinks) Claim(c fiber.Ctx) error {
	var body DeviceClaimRequest
	if err := c.Bind().Body(&body); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid body")
	}
	p, err := h.svc.Claim(c.Context(), body.Code, body.Name, body.Platform)
	if err != nil {
		return deviceLinkError(c, err)
	}
	return c.Status(fiber.StatusCreated).JSON(DeviceClaimResponse{
		PairingID: p.PairingID.String(),
		MatchCode: p.MatchCode,
		PollToken: p.PollToken,
		ExpiresAt: p.ExpiresAt.UTC().Format(tsLayout),
	})
}

// DeviceCollectRequest is the phone's poll.
type DeviceCollectRequest struct {
	PairingID string `json:"pairing_id"`
	PollToken string `json:"poll_token"`
}

// Collect handles POST /auth/device/collect (public, rate limited):
// 202 while waiting, then 200 with the session cookie, once.
func (h *DeviceLinks) Collect(c fiber.Ctx) error {
	var body DeviceCollectRequest
	if err := c.Bind().Body(&body); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid body")
	}
	id, err := uuid.Parse(body.PairingID)
	if err != nil {
		return deviceLinkError(c, services.ErrDeviceLinkNotFound)
	}
	got, err := h.svc.Collect(c.Context(), id, body.PollToken, c.IP(), c.Get("User-Agent"))
	if errors.Is(err, services.ErrDeviceLinkPending) {
		return c.Status(fiber.StatusAccepted).JSON(fiber.Map{"status": "waiting"})
	}
	if err != nil {
		return deviceLinkError(c, err)
	}
	c.Cookie(&fiber.Cookie{
		Name:     middleware.SessionCookieName,
		Value:    got.Session.CookieValue,
		Path:     "/",
		Expires:  got.Session.AbsoluteExpiry,
		MaxAge:   int(time.Until(got.Session.AbsoluteExpiry).Seconds()),
		HTTPOnly: true,
		Secure:   h.cookieMode == CookieModeProd,
		SameSite: fiber.CookieSameSiteStrictMode,
	})
	return c.JSON(fiber.Map{"device_id": got.Device.ID.String()})
}
