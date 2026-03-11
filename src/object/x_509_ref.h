#ifndef X_509_REF_H
#define X_509_REF_H

#include <openssl/x509.h>
#include "data_structure/utarray.h"
struct x_509_ref {
    X509 *x509;
	unsigned int references;
};

struct x_509_ref *x_509_ref_create(X509 *x509);
void x_509_ref_refget(struct x_509_ref *x_509_ref);
void x_509_ref_refput(struct x_509_ref *x_509_ref);

#endif /* X_509_REF_H */