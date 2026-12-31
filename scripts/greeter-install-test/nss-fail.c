#include <nss.h>
#include <errno.h>
#include <grp.h>
enum nss_status _nss_hbfail_getgrnam_r(const char *n, struct group *g, char *b, size_t l, int *e) { *e = ECONNREFUSED; return NSS_STATUS_UNAVAIL; }
enum nss_status _nss_hbfail_getgrgid_r(gid_t id, struct group *g, char *b, size_t l, int *e) { *e = ECONNREFUSED; return NSS_STATUS_UNAVAIL; }
