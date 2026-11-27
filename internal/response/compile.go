package response

import (
	"fmt"
	"strings"
	"time"
)

// Table is the only nftables table this package owns.
const Table = "netshield_resp"

// Compile renders the complete ruleset for the active actions. It replaces any
// previous version of the table in one atomic nft transaction, so a reload has
// no gap in which a block is missing. Elements carry their own timeout, so
// enforcement ends at the expiry even if no NetShield process is running.
//
// Rule order is the precedence: traffic from protected hosts, and replies to
// connections they started, is accepted first; then quarantine; then address
// blocks. A blocked remote therefore still cannot start a connection to a
// protected host, but an administrator can still reach it. Chains sit at priority -10, ahead of the
// gateway's own forward chain, and only ever drop or accept.
func Compile(actions []Action, protected []string, now time.Time) string {
	var blocks, qips, qmacs []string
	for _, a := range actions {
		if a.Status != StatusActive {
			continue
		}
		left := int(a.ExpiresAt.Sub(now).Seconds())
		if left < 1 {
			continue // already expired; Reconcile marks it
		}
		switch a.Kind {
		case KindIP:
			blocks = append(blocks, fmt.Sprintf("%s timeout %ds", a.Target, left))
		case KindQuarantine:
			if a.IP != "" {
				qips = append(qips, fmt.Sprintf("%s timeout %ds", a.IP, left))
			}
			if a.MAC != "" {
				qmacs = append(qmacs, fmt.Sprintf("%s timeout %ds", a.MAC, left))
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table ip %s\ndelete table ip %s\ntable ip %s {\n", Table, Table, Table)
	set := func(name, typ, flags string, elems []string) {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tflags %s\n", name, typ, flags)
		if len(elems) > 0 {
			fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
		}
		b.WriteString("\t}\n")
	}
	set("protected", "ipv4_addr", "interval", protected)
	set("block_ips", "ipv4_addr", "interval,timeout", blocks)
	set("q_ips", "ipv4_addr", "timeout", qips)
	set("q_macs", "ether_addr", "timeout", qmacs)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
	b.WriteString("\t\tip saddr @protected accept\n\t\tip daddr @protected ct state established,related accept\n")
	b.WriteString("\t\tip saddr @q_ips udp dport 67 accept\n\t\tether saddr @q_macs udp dport 67 accept\n")
	b.WriteString("\t\tip saddr @q_ips counter drop\n\t\tether saddr @q_macs counter drop\n")
	b.WriteString("\t\tip saddr @block_ips counter drop\n\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -10; policy accept;\n")
	b.WriteString("\t\tip saddr @protected accept\n\t\tip daddr @protected ct state established,related accept\n")
	b.WriteString("\t\tip saddr @q_ips counter drop\n\t\tip daddr @q_ips counter drop\n\t\tether saddr @q_macs counter drop\n")
	b.WriteString("\t\tip saddr @block_ips counter drop\n\t\tip daddr @block_ips counter drop\n\t}\n}\n")
	return b.String()
}

// Flush returns the script that removes the table. It needs no database.
func Flush() string {
	return fmt.Sprintf("add table ip %s\ndelete table ip %s\n", Table, Table)
}
