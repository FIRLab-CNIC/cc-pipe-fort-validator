#include "rpp.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/x509v3.h>

#include "log.h"
#include "object/crl.h"
#include "object/ghostbusters.h"
#include "object/roa.h"
#include "object/certificate.h"
#include "object/tal.h"
#include "rtr/db/db_table.h"
#include "rtr/db/vrps.h"
#include "thread_var.h"
#include "common.h"
#include "types/uri.h"
#include "rrdp.h"
#include "cache/local_cache.h"
#include "nid.h"
#include "file.h"
#include "resource/ip4.h"
#include "cc_pipe_header.h"
extern struct mpscq *cc_pipe_queue;

// Helper: check whether the URI is already downloaded (without triggering download)
static bool check_uri_downloaded(struct rpki_cache *cache, const char *uri_str)
{
	if (uri_str == NULL) return true; // Treat null URI as already downloaded
	
	struct rpki_uri *uri = NULL;
	int error = uri_create(&uri, tal_get_file_name(validation_tal(state_retrieve())), 
	                      str_starts_with(uri_str, "https://") ? UT_HTTPS : UT_RSYNC, 
	                      false, NULL, uri_str);
	if (error) {
		pr_val_debug("Failed to create URI from string: %s", uri_str);
		return false;
	}
	
	// Directly check whether the local cache file exists
	const char *local_path = uri_get_local(uri);
	error = file_exists(local_path);
	bool is_downloaded = (error == 0);
	
	if (is_downloaded) {
		pr_val_debug("URI file exists in cache: %s -> %s", uri_str, local_path);
	} else {
		pr_val_debug("URI file not found in cache: %s -> %s (error: %d)", 
		    uri_str, local_path, error);
	}
	
	uri_refput(uri);
	return is_downloaded;
}


static int
rpp_add_x_509(struct rpp *pp, struct x_509_ref *x_509_ref);
static void
rpp_cleanup_x_509s(struct rpp *pp);

struct rpp *
rpp_create(void)
{
	struct rpp *result;

	result = pmalloc(sizeof(struct rpp));

	uris_init(&result->certs);
	result->crl.uri = NULL;
	result->crl.stack = NULL;
	result->crl.error = 0;
	uris_init(&result->roas);
	uris_init(&result->ghostbusters);

    result->x_509s_count = 0;
    for (unsigned int i = 0; i < 10; i++) result->x_509s[i] = NULL;
	result->resources = NULL;
	result->uri = NULL;

	result->references = 1;

	return result;
}

void
rpp_refget(struct rpp *pp)
{
	pp->references++;
}

void
rpp_refput(struct rpp *pp)
{
	pp->references--;
	if (pp->references == 0) {
		if(pp->uri != NULL)
			uri_refput(pp->uri);
		uris_cleanup(&pp->certs);
		if (pp->crl.uri != NULL)
			uri_refput(pp->crl.uri);
		if (pp->crl.stack != NULL)
			sk_X509_CRL_pop_free(pp->crl.stack, X509_CRL_free);
		uris_cleanup(&pp->roas);
		uris_cleanup(&pp->ghostbusters);
		rpp_cleanup_x_509s(pp);
		if(pp->resources != NULL)
			resources_destroy(pp->resources);
		free(pp);
	}
}


void
rpp_set_x_509s(struct rpp *pp, struct rpp* parent_pp,struct x_509_ref *x_509_ref)
{
	if(parent_pp != NULL){
        for (unsigned int i = 0; i < parent_pp->x_509s_count; i++)
            rpp_add_x_509(pp, parent_pp->x_509s[i]);
	}
	rpp_add_x_509(pp, x_509_ref);
}

void
rpp_get_x_509s(struct rpp *pp, STACK_OF(X509) **x509s)
{
	if(*x509s != NULL){
		while (sk_X509_num(*x509s)>0) sk_X509_pop(*x509s);
	}else{
		*x509s = sk_X509_new_null();
	}
		
    if(pp == NULL)
		return;
    for (unsigned int i = 0; i < pp->x_509s_count; i++)
        sk_X509_push(*x509s, pp->x_509s[i]->x509);
}

static int
rpp_add_x_509(struct rpp *pp, struct x_509_ref *x_509_ref)
{	
    if (pp->x_509s_count >= 10)
        return pr_val_err("X509 chain too deep (max 10)");
    x_509_ref_refget(x_509_ref);
    pp->x_509s[pp->x_509s_count++] = x_509_ref;
	return 0;
}


static void
rpp_cleanup_x_509s(struct rpp *pp)
{
    for (unsigned int i = 0; i < pp->x_509s_count; i++)
        if (pp->x_509s[i] != NULL)
            x_509_ref_refput(pp->x_509s[i]);
    pp->x_509s_count = 0;
}

/** Steals ownership of @uri. */
int
rpp_add_cer(struct rpp *pp, struct rpki_uri *uri)
{
	uris_add(&pp->certs, uri);
	return 0;
}

/** Steals ownership of @uri. */
int
rpp_add_roa(struct rpp *pp, struct rpki_uri *uri)
{
	uris_add(&pp->roas, uri);
	return 0;
}

/** Steals ownership of @uri. */
int
rpp_add_gbr(struct rpp *pp, struct rpki_uri *uri)
{
	uris_add(&pp->ghostbusters, uri);
	return 0;
}

/** Steals ownership of @uri. */
int
rpp_add_crl(struct rpp *pp, struct rpki_uri *uri)
{
	/* rfc6481#section-2.2 */
	if (pp->crl.uri)
		return pr_val_err("Repository Publication Point has more than one CRL.");

	pp->crl.uri = uri;
	return 0;
}

struct rpki_uri *
rpp_get_crl(struct rpp const *pp)
{
	return pp->crl.uri;
}

static int
add_crl_to_stack(struct rpp *pp, STACK_OF(X509_CRL) *crls)
{
	X509_CRL *crl;
	int error;
	int idx;

	fnstack_push_uri(pp->crl.uri);

	error = crl_load(pp->crl.uri, &crl);
	if (error)
		goto end;

	idx = sk_X509_CRL_push(crls, crl);
	if (idx <= 0) {
		error = val_crypto_err("Could not add CRL to a CRL stack");
		X509_CRL_free(crl);
		goto end;
	}

end:
	fnstack_pop();
	return error;
}

/**
 * Returns the pp's CRL in stack form (which is how libcrypto functions want
 * it).
 * The stack belongs to @pp and should not be released. Can be NULL, in which
 * case you're currently validating the TA (since it lacks governing CRL).
 */
int
rpp_crl(struct rpp *pp, STACK_OF(X509_CRL) **result)
{
	STACK_OF(X509_CRL) *stack;

	/* -- Short circuits -- */
	if (pp == NULL) {
		/* No pp = currently validating TA. There's no CRL. */
		*result = NULL;
		return 0;
	}
	if (pp->crl.uri == NULL) {
		/* rpp_crl() assumes the rpp has been populated already. */
		pr_crit("RPP lacks a CRL.");
	}
	if (pp->crl.stack != NULL) {
		/* Result already cached. */
		*result = pp->crl.stack;
		return 0;
	}
	if (pp->crl.error) {
		/* Pretend that we did everything below. */
		return pp->crl.error;
	}

	/* -- Actually initialize pp->crl.stack. -- */
	stack = sk_X509_CRL_new_null();
	if (stack == NULL)
		enomem_panic();
	pp->crl.error = add_crl_to_stack(pp, stack);
	if (pp->crl.error) {
		sk_X509_CRL_pop_free(stack, X509_CRL_free);
		return pp->crl.error;
	}

	pp->crl.stack = stack;
	*result = stack;
	return 0;
}

static int
__cert_traverse(struct rpp *pp,struct FFIRpkiObject** objs,int *index,char** cert_uris, struct deferred_cert *immediate_deferreds, int *immediate_count)
{
	struct validation *state;
	struct cert_stack *certstack;
	ssize_t i;
	struct deferred_cert deferred;

	if (pp->certs.len == 0)
		return 0;

	state = state_retrieve();
	certstack = validation_certstack(state);

	deferred.pp = pp;
	/*
	 * The for is inverted, to achieve FIFO behavior since the separator.
	 * Not really important; it simply makes the traversal order more
	 * intuitive.
	 */
	for (i = pp->certs.len - 1; i >= 0; i--) {
		deferred.uri = pp->certs.array[i];
		deferred.is_downloaded = false;
		int error = 0;
		X509 *cert= NULL;
		enum cert_type certype;
		enum rpki_policy policy;
		struct sia_uris sia_uris;
		error = certificate_do_validate(pp, deferred.uri, &cert, &certype, &policy, &sia_uris);
		if(error || certype != CERTYPE_CA){
			if(cert != NULL){
				X509_free(cert);
			}
			continue;
		}
		if (certype == CERTYPE_CA){
			struct rpki_cache *cache = validation_cache(state);
			
			struct rpki_uri **uri;
			ARRAYLIST_FOREACH(&sia_uris.rpp, uri) {				
				if (cache_was_recently_downloaded(cache, *uri)) {
					deferred.is_downloaded = true;
					break;
				}
			}
		}
		
		struct resources* cert_resources;

		error = init_resources(cert, policy, certype, &cert_resources);
		if (error || cert_resources == NULL) {
			if (cert != NULL) {
				X509_free(cert);
			}
			continue;
		}

		struct sorted_array* ip4s = cert_resources->ip4s;
		struct sorted_array* ip6s = cert_resources->ip6s;
		struct r4_node* array = NULL;
		struct ipv6_range* array6 = NULL;
		unsigned int v4_count = 0;
		unsigned int v6_count = 0;
		if (ip4s != NULL) {
			sarray_get_inner(ip4s, &array, &v4_count);
		}
		if (ip6s != NULL) {
			sarray_get_inner(ip6s, &array6, &v6_count);
		}

		struct FFIIPResource* ip_resources = malloc(sizeof(struct FFIIPResource) * (v4_count + v6_count));
		for (int i = 0; i < v4_count; i++) {
			struct r4_node prefix = array[i];
			ip_resources[i].resource_type = 2;
			u_int32_t min = htonl(prefix.min);
			u_int32_t max = htonl(prefix.max);
			memcpy(&ip_resources[i].addr.ipv4, &min, 4);
			memcpy(&ip_resources[i].range_end.ipv4, &max, 4);

			ip_resources[i].prefix_len = 0;
		}
		for (int i = v4_count; i < v4_count + v6_count; i++) {
			struct ipv6_range prefix = array6[i - v4_count];
			ip_resources[i].resource_type = 3;
			memcpy(&ip_resources[i].addr.ipv6, &prefix.min, 16);
			memcpy(&ip_resources[i].range_end.ipv6, &prefix.max, 16);
			ip_resources[i].prefix_len = 0;
		}
		char* cert_name = uri_get_global(deferred.uri);
		char* parent_cert_name = uri_get_global(pp->uri);

		FFIRpkiObject* resource_cert = create_resource_cert(parent_cert_name, cert_name, ip_resources, v4_count + v6_count, get_current_ts());
		objs[*index] = resource_cert;
		cert_uris[*index] = cert_name;
		*index = *index + 1;

		free(ip_resources);
		
		resources_destroy(cert_resources);
		X509_free(cert);
		deferred.cert = NULL;
		deferred.sia_uris = sia_uris;
		deferred.certype = certype;
		deferred.policy = policy;
		if(deferred.is_downloaded){
			/* Collect now and let the caller handle it after certificate_traverse finishes */
			immediate_deferreds[(*immediate_count)++] = deferred;
			uri_refget(deferred.uri);
			rpp_refget(deferred.pp);
		}else{
			deferstack_push(certstack, &deferred);
		}
	}
	return 0;
}

/**
 * Traverses through all of @pp's known files, validating them.
 */
void
rpp_traverse(struct rpp *pp,struct FFIRpkiObject** objs,char** cert_uris,int *index, struct deferred_cert *immediate_deferreds, int *immediate_count)
{
	struct rpki_uri **uri;

	/*
	 * A subtree should not invalidate the rest of the tree, so error codes
	 * are ignored.
	 * (Errors log messages anyway.)
	 */

	/*
	 * Certificates cannot be validated now, because then the algorithm
	 * would be recursive.
	 * Store them in the defer stack (see cert_stack.h), will get back to
	 * them later.
	 */
	__cert_traverse(pp,objs,index,cert_uris, immediate_deferreds, immediate_count);
	char* cert_name = uri_get_global(pp->uri);
	/* Validate ROAs, apply validation_handler on them. */
	ARRAYLIST_FOREACH(&pp->roas, uri){
		roa_traverse(*uri, pp);

		struct validation_handler *handler;
		handler = get_current_threads_handler();
		struct db_table *table = handler->arg;
		unsigned int vrp_len = db_table_roa_count(table);
		struct FFIVRP* vrps = NULL;
		db_table_roa_to_ffivrp(table, &vrps);
		char* roa_name = uri_get_global(*uri);
		int64_t validation_ts = get_current_ts();
		objs[*index] = create_roa(cert_name, roa_name, vrps, vrp_len, validation_ts);
		cert_uris[*index] = roa_name;
		free(vrps);
		*index = *index + 1;
	}

	/*
	 * We don't do much with the ghostbusters right now.
	 * Just validate them.
	 */
	ARRAYLIST_FOREACH(&pp->ghostbusters, uri)
		ghostbusters_traverse(*uri, pp);
}
