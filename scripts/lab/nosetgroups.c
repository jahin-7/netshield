/* Lab-only shim: user namespaces created without newuidmap deny setgroups(2),
 * which makes daemons such as dnsmasq abort while dropping privileges. This
 * turns the call into a no-op. It is preloaded only inside the lab. */
#include <stddef.h>
#include <sys/types.h>

int setgroups(size_t size, const gid_t *list)
{
	(void)size;
	(void)list;
	return 0;
}
