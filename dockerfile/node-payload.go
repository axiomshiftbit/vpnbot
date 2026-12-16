// Loaded only by the node WARP outbound. WireGuard's normal byte counters
// include encrypted packets and keepalives. Count application buffers once,
// after routing and the destination ACL, for both WireGuard and MASQUE.
package nodepayload

import (
	"context"
	"strings"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
)

type Counters struct {
	up, down stats.Counter
}

func New(ctx context.Context) Counters {
	handler := session.FullHandlerFromContext(ctx)
	if handler == nil || handler.Tag() != "warp" {
		return Counters{}
	}
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager).ForSystem().Stats
	if !p.OutboundUplink || !p.OutboundDownlink {
		return Counters{}
	}
	manager := v.GetFeature(stats.ManagerType()).(stats.Manager)
	up, _ := manager.GetOrRegisterCounter("node>>>warp>>>traffic>>>uplink")
	down, _ := manager.GetOrRegisterCounter("node>>>warp>>>traffic>>>downlink")
	return Counters{up, down}
}

func (c Counters) Copy(ctx context.Context, up bool, src buf.Reader, dst buf.Writer, activity buf.CopyOption) error {
	in := session.InboundFromContext(ctx)
	if c.up == nil || c.down == nil || in == nil ||
		(in.Tag != "warp-resolved" && !strings.HasPrefix(in.Tag, "policy-")) ||
		(in.User != nil && strings.HasPrefix(in.User.Email, "vpnbot/probe")) {
		return buf.Copy(src, dst, activity)
	}
	counter := c.down
	if up {
		counter = c.up
	}
	return buf.Copy(src, dst, activity, buf.AddToStatCounter(counter))
}
