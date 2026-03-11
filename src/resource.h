#ifndef SRC_RESOURCE_H_
#define SRC_RESOURCE_H_

#include "asn1/asn1c/ASIdentifiers.h"
#include "asn1/asn1c/IPAddressFamily.h"
#include "resource/asn.h"
#include "types/address.h"

enum rpki_policy {
	/**
	 * If certificate `x`'s resources are not a subset of `x - 1`'s
	 * resources, then `x` is to be rejected.
	 */
	RPKI_POLICY_RFC6484,
	/**
	 * If certificate `x`'s resources are not a subset of `x - 1`'s
	 * resources, then the overclaiming resources are to be ignored.
	 */
	RPKI_POLICY_RFC8360,
};

int get_addr_family(OCTET_STRING_t *);

/* The resources we extracted from one certificate. */
struct resources {
	struct resources_ipv4 *ip4s;
	struct resources_ipv6 *ip6s;
	struct resources_asn *asns;
	enum rpki_policy policy;
	/**
	 * Should we ban the embedded certificate from defining its own
	 * resources? (Otherwise it's only allowed to inherit them.)
	 *
	 * This should not be implemented as a separate policy, because @policy
	 * still has to decide whether the certificate is allowed to contain
	 * classic or revised extensions.
	 */
	bool force_inherit;
};

struct resources *resources_create(enum rpki_policy, bool);
void resources_destroy(struct resources *);

int resources_add_ip(struct resources *, struct IPAddressFamily *);
int resources_add_asn(struct resources *, struct ASIdentifiers *, bool);

bool resources_empty(struct resources *);
bool resources_contains_asns(struct resources *, struct asn_range const *);
bool resources_contains_ipv4(struct resources *, struct ipv4_prefix const *);
bool resources_contains_ipv6(struct resources *, struct ipv6_prefix const *);

enum rpki_policy resources_get_policy(struct resources *);
void resources_set_policy(struct resources *, enum rpki_policy);

int resources_foreach_asn(struct resources *, foreach_asn_cb, void *);

#endif /* SRC_RESOURCE_H_ */
