#ifndef SRC_RPP_H_
#define SRC_RPP_H_

#include <openssl/safestack.h>
#include <openssl/x509.h>

#include "types/uri.h"
#include "object/x_509_ref.h"
#include "cc_pipe_header.h"
/** A Repository Publication Point (RFC 6481), as described by some manifest. */
struct rpp {
    // certificate uri of this rpp
    struct rpki_uri * uri;
	struct uri_list certs; /* Certificates */

	/*
	 * uri NULL implies stack NULL and error 0.
	 * If uri is set, stack might or might not be set.
	 * error is only relevant when uri is set and stack is unset.
	 */
	struct { /* Certificate Revocation List */
		struct rpki_uri *uri;
		/*
		 * CRL in libcrypto-friendly form.
		 * Initialized lazily; access via rpp_crl().
		 */
		STACK_OF(X509_CRL) *stack;
		/*
		 * Some error code if we already tried to initialize @stack but
		 * failed. Prevents us from wasting time doing it again, and
		 * flooding the log with identical error messages.
		 */
		int error;
	} crl;

	/* Fixed-size array for X509 references (max certificate chain depth).
	 * Length fixed to 15 as requested.
	 */
	struct x_509_ref *x_509s[10];
	unsigned int x_509s_count;
	struct resources *resources;
	/* The Manifest is not needed for now. */

	struct uri_list roas; /* Route Origin Attestations */

	struct uri_list ghostbusters;

	/*
	 * Note that the reference counting functions are not prepared for
	 * multithreading, because this is not atomic.
	 */
	unsigned int references;
};

struct rpp *rpp_create(void);
void rpp_refget(struct rpp *pp);
void rpp_refput(struct rpp *pp);
void rpp_set_x_509s(struct rpp *pp, struct rpp* parent_pp,struct x_509_ref *x_509_ref);
void rpp_get_x_509s(struct rpp *pp, STACK_OF(X509) **x509s);
int rpp_add_cer(struct rpp *, struct rpki_uri *);
int rpp_add_crl(struct rpp *, struct rpki_uri *);
int rpp_add_roa(struct rpp *, struct rpki_uri *);
int rpp_add_gbr(struct rpp *, struct rpki_uri *);

struct rpki_uri *rpp_get_crl(struct rpp const *);
int rpp_crl(struct rpp *, STACK_OF(X509_CRL) **);
/* Forward declaration from cert_stack.h to avoid header cycles */
struct deferred_cert;

void rpp_traverse(struct rpp *,struct FFIRpkiObject** ,char** ,int *, struct deferred_cert *, int *);
// void rpp_traverse(struct rpp *);

#endif /* SRC_RPP_H_ */
