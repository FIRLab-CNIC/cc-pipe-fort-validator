#ifndef SRC_CERT_STACK_H_
#define SRC_CERT_STACK_H_

#include <openssl/bn.h>

#include "object/certificate.h"
#include "object/name.h"

/*
 * One certificate stack is allocated per validation cycle, and it is used
 * through its entirety to hold the certificates relevant to the ongoing
 * validation.
 *
 * Keep in mind: This module deals with two different (but correlated) stack
 * data structures, and they both store "certificates" (albeit in different
 * representations):
 *
 * - Defer stack: This one stores certificates whose validation has been
 *   postponed during the validation cycle. (They were found in some manifest
 *   list, and haven't been opened yet.)
 *   It prevents us from having to validate the RPKI tree in a recursive manner,
 *   which would be prone to stack overflow.
 * - x509 stack: It is a chain of certificates, ready to be validated by
 *   libcrypto.
 *   For any given certificate being validated, this stack stores all of its
 *   parents.
 */

struct cert_stack;

struct deferred_cert {
	struct rpki_uri *uri;
	struct rpp *pp;
    bool is_downloaded;
    X509 *cert;
    struct sia_uris sia_uris;
    enum cert_type certype;
	enum rpki_policy policy;
};

int certstack_create(struct cert_stack **);
void certstack_destroy(struct cert_stack *);

void deferstack_push(struct cert_stack *, struct deferred_cert *cert);
int deferstack_pop(struct cert_stack *, struct deferred_cert *cert);
bool deferstack_is_empty(struct cert_stack *);
void set_certstack_x509s(struct cert_stack *stack, STACK_OF(X509) *x509s);
void set_certstack_metas(struct cert_stack *stack, struct rpki_uri *uri,
	struct resources *resources);
void remove_first_meta_do_nothing(struct cert_stack *stack);
int set_rpp_metadata(struct rpp *rpp, struct rpki_uri *uri, X509 *x509,
    enum rpki_policy policy, enum cert_type type);
int x509stack_push(struct cert_stack *, struct rpki_uri *, X509 *,
    enum rpki_policy, enum cert_type);
void x509stack_cancel(struct cert_stack *);
X509 *x509stack_peek(struct cert_stack *);
struct rpki_uri *x509stack_peek_uri(struct cert_stack *);
struct resources *x509stack_peek_resources(struct cert_stack *);
void x509stack_store_serial(struct cert_stack *, BIGNUM *);
typedef int (*subject_pk_check_cb)(bool *, char const *, void *);
int x509stack_store_subject(struct cert_stack *, struct rfc5280_name *,
    subject_pk_check_cb, void *);

STACK_OF(X509) *certstack_get_x509s(struct cert_stack *);
int certstack_get_x509_num(struct cert_stack *);
int
init_resources(X509 *, enum rpki_policy , enum cert_type ,
    struct resources **);
#endif /* SRC_CERT_STACK_H_ */
