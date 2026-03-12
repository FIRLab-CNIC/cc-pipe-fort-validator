#include <check.h>
#include <errno.h>
#include <stdlib.h>

#include "alloc.c"
#include "mock.c"
#include "types/address.c"
#include "types/delta.c"
#include "types/router_key.c"
#include "types/vrp.c"
#include "rtr/db/delta.c"
#include "rtr/db/deltas_array.c"

#define TOTAL_CREATED 16
static struct deltas *created[TOTAL_CREATED];

struct foreach_expect {
	struct deltas **cursor;
};

unsigned int
config_get_deltas_lifetime(void)
{
	return 3;
}

static int
foreach_cb(struct deltas *deltas, void *arg)
{
	struct foreach_expect *expect = arg;

	ck_assert_ptr_eq(*expect->cursor, deltas);
	expect->cursor++;

	return 0;
}

static void
assert_foreach_since(struct deltas_array *darray, unsigned int from,
    struct deltas **expected, unsigned int expected_len)
{
	struct foreach_expect expect;

	expect.cursor = expected;
	ck_assert_int_eq(0, darray_foreach_since(darray, from, foreach_cb,
	    &expect));
	ck_assert_ptr_eq(expected + expected_len, expect.cursor);
}

START_TEST(add_only)
{
	struct deltas_array *darray;
	struct deltas *expected[TOTAL_CREATED];
	unsigned int i;

	darray = darray_create();
	ck_assert_ptr_ne(NULL, darray);

	for (i = 0; i < TOTAL_CREATED; i++) {
		created[i] = deltas_create();
		ck_assert_ptr_ne(NULL, created[i]);
	}

	/* One run can contain an arbitrary number of deltas. */
	darray_validation_run_start(darray);
	for (i = 0; i < TOTAL_CREATED; i++) {
		darray_add(darray, created[i]);
		expected[i] = created[i];
	}

	ck_assert_uint_eq(TOTAL_CREATED, darray_len(darray));
	assert_foreach_since(darray, TOTAL_CREATED, expected, TOTAL_CREATED);

	/* Ask for only the tail. */
	assert_foreach_since(darray, 5, &expected[TOTAL_CREATED - 5], 5);

	/* from == 0 is a no-op and callback is never reached. */
	ck_assert_int_eq(0, darray_foreach_since(darray, 0, foreach_cb, NULL));

	/* from above available deltas is invalid. */
	ck_assert_int_eq(-EINVAL, darray_foreach_since(darray,
	    TOTAL_CREATED + 1, foreach_cb, NULL));

	darray_destroy(darray);
}
END_TEST

START_TEST(run_rollover)
{
	struct deltas_array *darray;
	struct deltas *expected[8];
	unsigned int i;

	darray = darray_create();
	ck_assert_ptr_ne(NULL, darray);

	for (i = 0; i < 8; i++) {
		created[i] = deltas_create();
		ck_assert_ptr_ne(NULL, created[i]);
	}

	/* run 1 */
	darray_validation_run_start(darray);
	darray_add(darray, created[0]);
	darray_add(darray, created[1]);

	/* run 2 */
	darray_validation_run_start(darray);
	darray_add(darray, created[2]);

	/* run 3 */
	darray_validation_run_start(darray);
	darray_add(darray, created[3]);
	darray_add(darray, created[4]);

	ck_assert_uint_eq(5, darray_len(darray));
	expected[0] = created[0];
	expected[1] = created[1];
	expected[2] = created[2];
	expected[3] = created[3];
	expected[4] = created[4];
	assert_foreach_since(darray, 5, expected, 5);

	/* run 4 (lifetime=3) should evict run 1 entirely. */
	darray_validation_run_start(darray);
	darray_add(darray, created[5]);
	darray_add(darray, created[6]);
	darray_add(darray, created[7]);

	ck_assert_uint_eq(6, darray_len(darray));
	expected[0] = created[2];
	expected[1] = created[3];
	expected[2] = created[4];
	expected[3] = created[5];
	expected[4] = created[6];
	expected[5] = created[7];
	assert_foreach_since(darray, 6, expected, 6);

	/* Tail query across run boundaries. */
	assert_foreach_since(darray, 4, &expected[2], 4);

	ck_assert_int_eq(-EINVAL, darray_foreach_since(darray, 7,
	    foreach_cb, NULL));

	darray_destroy(darray);
}
END_TEST

static Suite *deltas_array_suite(void)
{
	Suite *suite;
	TCase *core;

	core = tcase_create("Core");
	tcase_add_test(core, add_only);
	tcase_add_test(core, run_rollover);

	suite = suite_create("Deltas Array");
	suite_add_tcase(suite, core);
	return suite;
}

int main(void)
{
	Suite *suite;
	SRunner *runner;
	int tests_failed;

	suite = deltas_array_suite();

	runner = srunner_create(suite);
	srunner_run_all(runner, CK_NORMAL);
	tests_failed = srunner_ntests_failed(runner);
	srunner_free(runner);

	return (tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
