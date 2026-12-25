//go:build with_quic

// SPDX-License-Identifier: GPL-3.0-or-later
package tuic

import "time"

// Every change of the user list restarts the process. Its context is cancelled
// first, so all sessions are already sending CONNECTION_CLOSE when the scopes
// are closed. Keep the socket open until those packets leave: otherwise clients
// of the other users wait for the QUIC idle timeout (30 s) before reconnecting.
func vpnBotNotifyClients() error {
	time.Sleep(200 * time.Millisecond)
	return nil
}
