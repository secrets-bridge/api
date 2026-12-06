package services

import (
	"context"

	"github.com/secrets-bridge/api/pkg/runtime"
)

// RejectAuditWindow is rejectAuditWindow for callers outside this
// package that fold rejection audits the same way (skills#113).
const RejectAuditWindow = rejectAuditWindow

// ClaimCountedRejectAuditSlot reports whether this (subject, reason)
// rejection should be written to audit_events, and how many identical
// rejections the slot folded since its previous row. The first rejection
// in each rejectAuditWindow wins a Redis SET NX EX slot. One that loses
// increments a counter beside the slot; the next one that wins takes the
// counter (GETDEL) and returns it, so the row it writes can say how many
// events it stands for. Without Redis, or on any Redis error, it returns
// (true, 0): auditability must not depend on the cache being up.
//
// kind is the runtime key kind of the caller's slots (API-N-07 for
// agents, skills#113 for Gateway admin denials).
func ClaimCountedRejectAuditSlot(ctx context.Context, rdb *runtime.Client, kind, subject, reason string) (bool, int64) {
	if rdb == nil {
		return true, 0
	}
	key := rdb.Key(kind, subject+":"+reason)
	cctx, cancel := withCacheDeadline(ctx)
	defer cancel()
	ok, err := rdb.Raw().SetNX(cctx, key, "1", rejectAuditWindow).Result()
	_ = countTimeout(err)
	if err != nil {
		return true, 0
	}
	counter := key + ":suppressed"
	if !ok {
		pipe := rdb.Raw().TxPipeline()
		pipe.Incr(cctx, counter)
		pipe.Expire(cctx, counter, rejectAuditSuppressedTTL)
		_, err := pipe.Exec(cctx)
		_ = countTimeout(err)
		return false, 0
	}
	n, err := rdb.Raw().GetDel(cctx, counter).Int64()
	_ = countTimeout(err)
	if err != nil {
		return true, 0
	}
	return true, n
}
