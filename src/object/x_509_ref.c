#include "x_509_ref.h"

static void print_cert_info(X509 *cert,char* name,char* position) {
		X509_NAME *subject_name = X509_get_subject_name(cert);
		if (subject_name != NULL) {
			printf("success to get subject name of %s %s\n", name, position);
			char *subject_str = X509_NAME_oneline(subject_name, NULL, 0);
			printf("%s Subject Name: %s\n", name, subject_str);
			OPENSSL_free(subject_str); // Must free the string returned by X509_NAME_oneline()
		} else {
			printf("Failed to get subject name of %s %s\n", name, position);
		}

		X509_NAME *issuer_name = X509_get_issuer_name(cert);
		if (issuer_name != NULL) {
			printf("success to get issuer name of %s %s\n", name, position);
			char *issuer_str = X509_NAME_oneline(issuer_name, NULL, 0);
			printf("%s Issuer Name: %s\n", name, issuer_str);
			OPENSSL_free(issuer_str); // Must free the string returned by X509_NAME_oneline()
		} else {
			printf("Failed to get issuer name of %s %s\n", name, position);
		}
}

struct x_509_ref *
x_509_ref_create(X509 *x509_cert)
{
    struct x_509_ref *x_509_ref = NULL;

    x_509_ref = (struct x_509_ref *)malloc(sizeof(struct x_509_ref));
    x_509_ref->x509 = x509_cert;
    x_509_ref->references = 1;
    return x_509_ref;
}


void
x_509_ref_refget(struct x_509_ref *x_509_ref)
{
    x_509_ref->references++;
}

void
x_509_ref_refput(struct x_509_ref *x_509_ref)
{
    x_509_ref->references--;
    if (x_509_ref->references == 0) {
        X509_free(x_509_ref->x509);
        free(x_509_ref);
    }
}