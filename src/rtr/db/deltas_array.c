#include "rtr/db/deltas_array.h"

#include <errno.h>
#include <limits.h>

#include "alloc.h"
#include "config.h"

struct deltas_array {
	struct delta_node **run_heads; /* Circular array of run heads. */
	struct delta_node **run_tails; /* Circular array of run tails. */
	unsigned int *run_lens; /* Delta count per run slot. */
	unsigned int max_runs; /* Capacity in validation runs. */
	unsigned int run_count; /* Occupied run slots. */
	unsigned int last_run; /* Index of latest run. */
	unsigned int len; /* Total stored deltas. */
};

struct delta_node {
	struct deltas *delta;
	struct delta_node *next;
};

static void
clear_run(struct deltas_array *darray, unsigned int idx)
{
	struct delta_node *node;
	struct delta_node *tmp;

	node = darray->run_heads[idx];
	while (node != NULL) {
		tmp = node->next;
		deltas_refput(node->delta);
		free(node);
		node = tmp;
	}

	darray->run_heads[idx] = NULL;
	darray->run_tails[idx] = NULL;
	darray->run_lens[idx] = 0;
}

struct deltas_array *
darray_create(void)
{
	struct deltas_array *result;
	unsigned int max_runs;

	result = pmalloc(sizeof(struct deltas_array));

	max_runs = config_get_deltas_lifetime();
	result->run_heads = pcalloc(max_runs, sizeof(struct delta_node *));
	result->run_tails = pcalloc(max_runs, sizeof(struct delta_node *));
	result->run_lens = pcalloc(max_runs, sizeof(unsigned int));
	result->max_runs = max_runs;
	result->run_count = 0;
	result->last_run = UINT_MAX;
	result->len = 0;

	return result;
}

void
darray_destroy(struct deltas_array *darray)
{
	darray_clear(darray);
	free(darray->run_heads);
	free(darray->run_tails);
	free(darray->run_lens);
	free(darray);
}

unsigned int
darray_len(struct deltas_array *darray)
{
	return darray->len;
}

void
darray_validation_run_start(struct deltas_array *darray)
{
	unsigned int idx;

	if (darray->max_runs == 0)
		return;

	if (darray->run_count < darray->max_runs) {
		idx = darray->run_count;
		darray->run_count++;
	} else {
		idx = (darray->last_run == darray->max_runs - 1)
		    ? 0 : (darray->last_run + 1);
		darray->len -= darray->run_lens[idx];
		clear_run(darray, idx);
	}

	darray->last_run = idx;
}

void
darray_add(struct deltas_array *darray, struct deltas *addend)
{
	struct delta_node *node;
	unsigned int idx;

	if (darray->max_runs == 0) {
		deltas_refput(addend);
		return;
	}

	if (darray->run_count == 0)
		darray_validation_run_start(darray);

	node = pmalloc(sizeof(struct delta_node));
	node->delta = addend;
	node->next = NULL;

	idx = darray->last_run;
	if (darray->run_tails[idx] == NULL)
		darray->run_heads[idx] = node;
	else
		darray->run_tails[idx]->next = node;

	darray->run_tails[idx] = node;
	darray->run_lens[idx]++;
	darray->len++;
}

void
darray_clear(struct deltas_array *darray)
{
	unsigned int i;

	for (i = 0; i < darray->max_runs; i++)
		clear_run(darray, i);

	darray->run_count = 0;
	darray->last_run = UINT_MAX;
	darray->len = 0;
}

int
darray_foreach_since(struct deltas_array *darray, unsigned int from,
    darray_foreach_cb cb, void *arg)
{
	unsigned int run_idx;
	unsigned int run_ord;
	unsigned int skip;
	unsigned int i;
	struct delta_node *node;
	int error;

	if (from == 0)
		return 0;
	if (from > darray->len)
		return -EINVAL;
	if (darray->run_count == 0)
		return -EINVAL;

	run_idx = (darray->run_count < darray->max_runs)
	    ? 0
	    : ((darray->last_run == darray->max_runs - 1)
	    ? 0 : (darray->last_run + 1));
	skip = darray->len - from;

	for (run_ord = 0; run_ord < darray->run_count; run_ord++) {
		i = (run_idx + run_ord >= darray->max_runs)
		    ? (run_idx + run_ord - darray->max_runs)
		    : (run_idx + run_ord);

		if (skip >= darray->run_lens[i]) {
			skip -= darray->run_lens[i];
			continue;
		}

		node = darray->run_heads[i];
		while (skip > 0) {
			node = node->next;
			skip--;
		}

		while (node != NULL) {
			error = cb(node->delta, arg);
			if (error)
				return error;
			node = node->next;
		}
	}

	return 0;
}
