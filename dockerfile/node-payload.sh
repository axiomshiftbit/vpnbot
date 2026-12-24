#!/bin/sh
# Each supported slot has the same two buf.Copy calls. Refuse a changed
# upstream layout instead of silently shipping counters that always read zero.
set -eu
mkdir proxy/nodepayload
cp "$(dirname "$0")/node-payload.go" proxy/nodepayload/counters.go
# v26.12.22 removed features/: an outbound now takes its managers from
# core/runtime, and core itself imports every proxy (an import cycle here).
if [ -d core/runtime ]; then
    sed -i '
        s#xray-core/core"#xray-core/core/runtime"#
        s#xray-core/features/policy"#xray-core/app/proxyman/outbound"#
        s#xray-core/features/stats"#xray-core/app/stats"#
        s#session.FullHandlerFromContext(ctx)#outbound.FromContext(ctx)#
        s#core.MustFromContext(ctx)#runtime.MustFromContext(ctx)#
        s#v.GetFeature(policy.ManagerType()).(policy.Manager)#v.Policy#
        s#v.GetFeature(stats.ManagerType()).(stats.Manager)#v.Stats#
    ' proxy/nodepayload/counters.go
    gofmt -w proxy/nodepayload/counters.go
fi
for kind in wireguard masque; do
    file=proxy/$kind/client.go
    if [ "$kind" = masque ] && [ ! -f "$file" ]; then continue; fi
    case "$kind" in
        wireguard) name=Handler; receiver=h;;
        masque) name=Client; receiver=c;;
    esac
    sed -i "
        /github.com\\/xtls\\/xray-core\\/common\\/session\"/a\\
\\t\"github.com/xtls/xray-core/proxy/nodepayload\"
        /^type $name struct {/a\\
\\tpayload nodepayload.Counters
        /&$name{\$/a\\
\\t\\tpayload: nodepayload.New(ctx),
        s/return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))/return $receiver.payload.Copy(ctx, true, link.Reader, writer, buf.UpdateActivity(timer))/
        s/return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))/return $receiver.payload.Copy(ctx, false, reader, link.Writer, buf.UpdateActivity(timer))/
    " "$file"
    test "$(grep -c 'payload: nodepayload.New(ctx)' "$file")" = 1
    test "$(grep -c 'payload.Copy(ctx, true,' "$file")" = 1
    test "$(grep -c 'payload.Copy(ctx, false,' "$file")" = 1
    gofmt -w "$file"
done

# Loopback reuses a link which already counts the authenticated user. Keep
# the user for routing but do not wrap that same stream in counters twice.
sed -i '/^type Inbound struct {/a\
\tLoopbackRedispatch bool
' common/session/session.go
sed -i '/inbound.Tag = l.inboundTag/a\
\tinbound.LoopbackRedispatch = true
' proxy/loopback/loopback.go
sed -i '/^func \(WrapLink\|wrapLinkWithInbound\)(/,/^}/s/if sessionInbound != nil {/if sessionInbound != nil \&\& !sessionInbound.LoopbackRedispatch {/' app/dispatcher/default.go
for file in common/session/session.go proxy/loopback/loopback.go app/dispatcher/default.go; do
    test "$(grep -c LoopbackRedispatch "$file")" = 1
    gofmt -w "$file"
done
