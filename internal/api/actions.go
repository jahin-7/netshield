package api

import (
	"context"
	"io"
	"net/netip"
	"time"

	"github.com/jahin-7/netshield/internal/response"
	"github.com/jahin-7/netshield/internal/scan"
)

// ProposeRequest is a firewall action requested from the dashboard.
type ProposeRequest struct {
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Reason     string `json:"reason"`
	Alert      int64  `json:"alert,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// ProposeAction records a firewall action as pending. Nothing is enforced.
func (b *Backend) ProposeAction(ctx context.Context, actor string, client netip.Addr, r ProposeRequest) (*response.Action, error) {
	m, closeAll, err := b.response(client)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	return m.Propose(ctx, response.Request{Kind: r.Kind, Target: r.Target, Reason: r.Reason, SourceAlert: r.Alert,
		TTL: time.Duration(r.TTLSeconds) * time.Second, Actor: actor})
}

// ApproveAction enforces a pending action as the named administrator.
func (b *Backend) ApproveAction(ctx context.Context, actor string, client netip.Addr, id int64) (*response.Action, error) {
	m, closeAll, err := b.response(client)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	return m.Approve(ctx, id, actor)
}

// RejectAction refuses a pending action.
func (b *Backend) RejectAction(actor string, id int64, why string) error {
	m, closeAll, err := b.response(netip.Addr{})
	if err != nil {
		return err
	}
	defer closeAll()
	return m.Reject(id, actor, why)
}

// LiftAction ends an active action early.
func (b *Backend) LiftAction(ctx context.Context, actor string, id int64, why string) error {
	m, closeAll, err := b.response(netip.Addr{})
	if err != nil {
		return err
	}
	defer closeAll()
	return m.Lift(ctx, id, actor, why)
}

// Upload scans one submitted file. The stream is size-limited by the scanner.
func (b *Backend) Upload(ctx context.Context, r io.Reader, name, actor string) (*scan.Scan, error) {
	svc, db, _, _, err := b.scanService()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return svc.Scan(ctx, r, name, actor)
}

// ReleaseScan takes a file out of quarantine on explicit approval.
func (b *Backend) ReleaseScan(id, actor, reason string) (string, error) {
	svc, db, _, _, err := b.scanService()
	if err != nil {
		return "", err
	}
	defer db.Close()
	return svc.Release(id, actor, reason)
}

// DeleteScan deletes a held file on explicit approval.
func (b *Backend) DeleteScan(id, actor, reason string) error {
	svc, db, _, _, err := b.scanService()
	if err != nil {
		return err
	}
	defer db.Close()
	return svc.Delete(id, actor, reason)
}

// ApproveAgent records the device owner's consent for an agent.
func (b *Backend) ApproveAgent(agentID, mac, by, note string) error {
	svc, closeDB, err := b.endpointService()
	if err != nil {
		return err
	}
	defer closeDB()
	return svc.Approve(agentID, mac, by, note)
}

// RevokeAgent withdraws consent for an agent.
func (b *Backend) RevokeAgent(agentID, by, reason string) error {
	svc, closeDB, err := b.endpointService()
	if err != nil {
		return err
	}
	defer closeDB()
	return svc.Revoke(agentID, by, reason)
}
