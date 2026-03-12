#include <errno.h>

#include "config.h"
#include "extension.h"
#include "http/http.h"
#include "log.h"
#include "nid.h"
#include "print_file.h"
#include "rtr/rtr.h"
#include "thread_var.h"
#include "xml/relax_ng.h"
#include "mpscq/mpscq.h"
#include "cc_pipe_header.h"
#include "rtr/db/vrps.h"
#include "rtr/db/deltas_array.h"
struct mpscq *cc_pipe_queue = NULL;
extern struct rwlock state_lock;
extern struct state state;

static int
fort_standalone(void)
{
	int error;

	pr_op_info("Updating cache...");

	error = vrps_update(NULL);
	if (error)
	{
		pr_op_err("Validation unsuccessful; results unusable.");
		return error;
	}

	pr_op_info("Done.");
	return 0;
}

void cc_pipe_listerer()
{
	// todo: add tals from config
	char **tals = malloc(sizeof(char *) * 10);
	tals[0] = strdup("https://rpki.afrinic.net/repository/AfriNIC.cer");
	tals[1] = strdup("rsync://rpki.afrinic.net/repository/AfriNIC.cer");
	tals[2] = strdup("https://rpki.apnic.net/repository/apnic-rpki-root-iana-origin.cer");
	tals[3] = strdup("rsync://rpki.apnic.net/repository/apnic-rpki-root-iana-origin.cer");
	tals[4] = strdup("https://rrdp.arin.net/arin-rpki-ta.cer");
	tals[5] = strdup("rsync://rpki.arin.net/repository/arin-rpki-ta.cer");
	tals[6] = strdup("https://rrdp.lacnic.net/ta/rta-lacnic-rpki.cer");
	tals[7] = strdup("rsync://repository.lacnic.net/rpki/lacnic/rta-lacnic-rpki.cer");
	tals[8] = strdup("https://rpki.ripe.net/ta/ripe-ncc-ta.cer");
	tals[9] = strdup("rsync://rpki.ripe.net/ta/ripe-ncc-ta.cer");
	void *manager = new_manager(tals, 5, true);
	for (int i = 0; i < 10; i++)
	{
		free(tals[i]);
	}
	free(tals);
	void *cluster_cache = new_cluster_cache();
	void *sharding_controller = new_sharding_controller(10);
	uint32_t serial;
	FFIVUR *vurs = NULL; // Point directly to the FFIVUR array
	size_t vurs_len = 0;
	FFIVRP *vrps = NULL;
	size_t vrps_len = 0;
	initialize_logging_fern("fort.log");
	while (true)
	{
		struct FFIMessage *msg = mpscq_dequeue(cc_pipe_queue);
		if (msg != NULL)
		{	
			if (msg->message_type == (uint8_t)0)
			{
				rwlock_write_lock(&state_lock);
				darray_validation_run_start(state.deltas);
				rwlock_unlock(&state_lock);
				validation_run_start(sharding_controller);
			}
			handle_message(manager, msg);
			drain_free_vurs(manager, cluster_cache);
			free_message(msg);
		}

		if (try_to_update_cache(sharding_controller, cluster_cache, &serial, &vurs, &vurs_len))
		{
			if (vurs_len > 0)
			{
				get_vrp_snapshot(sharding_controller,&vrps,&vrps_len);
				struct db_table *new_base = db_table_create();
				pr_op_warn("total vrp len: %d",vrps_len);
				for (size_t i = 0; i < vrps_len; i++)
				{
					FFIVRP ffivrp = vrps[i];
					struct hashable_roa *roa = malloc(sizeof(struct hashable_roa));
					memset(&roa->data, 0, sizeof(roa->data));
					if (ffivrp.resource_type == 0)
					{
						roa->data.addr_fam = AF_INET;
						uint32_t addr = 0;
						addr = (ffivrp.addr.ipv4[3] << 24) | (ffivrp.addr.ipv4[2] << 16) | (ffivrp.addr.ipv4[1] << 8) | ffivrp.addr.ipv4[0];
						roa->data.prefix.v4.s_addr = addr;
					}
					else if (ffivrp.resource_type == 1)
					{
						roa->data.addr_fam = AF_INET6;
						memcpy(roa->data.prefix.v6.s6_addr, ffivrp.addr.ipv6, 16);
					}
					roa->data.asn = ffivrp.asn;
					roa->data.prefix_length = ffivrp.prefix_len;
					roa->data.max_prefix_length = ffivrp.max_length;
					add_roa(new_base, roa);	
				}
				free_vrps(&vrps,vrps_len);
				vrps_len = 0;

				rwlock_write_lock(&state_lock);
				struct deltas *new_deltas = deltas_create();
				
				bool first = false;
				if (state.base == NULL){
					first = true;
				}
				db_table_destroy(state.base);
				state.base = new_base;
				for (size_t i = 0; i < vurs_len; i++)
				{
					FFIVUR vur = vurs[i];
					struct vrp *vrp = malloc(sizeof(struct vrp));
					memset(vrp, 0, sizeof(*vrp));
					if (vur.vrp.resource_type == 0)
					{
						vrp->addr_fam = AF_INET;
						uint32_t addr = 0;
						addr = (vur.vrp.addr.ipv4[3] << 24) | (vur.vrp.addr.ipv4[2] << 16) | (vur.vrp.addr.ipv4[1] << 8) | vur.vrp.addr.ipv4[0];
						vrp->prefix.v4.s_addr = addr;
					}
					else if (vur.vrp.resource_type == 1)
					{
						vrp->addr_fam = AF_INET6;
						memcpy(vrp->prefix.v6.s6_addr, vur.vrp.addr.ipv6, 16);
					}
					vrp->asn = vur.vrp.asn;
					vrp->prefix_length = vur.vrp.prefix_len;
					vrp->max_prefix_length = vur.vrp.max_length;

					if (vur.action == 0)
					{
						deltas_add_roa(new_deltas, vrp, FLAG_ANNOUNCEMENT, 'a', 0, 0);
					}
					else if (vur.action == 1)
					{
						deltas_add_roa(new_deltas, vrp, FLAG_WITHDRAWAL, 'a', 0, 0);
					}
					free(vrp);
				}
				state.serial++;
				if(first){
					deltas_refput(new_deltas);
				}
				else if (new_deltas != NULL){
					darray_add(state.deltas, new_deltas);
				}

				rwlock_unlock(&state_lock);
				rtr_notify();

				rwlock_read_lock(&state_lock);
				pr_op_warn("vurs_len from cc_pipe_listener: %zu, current roa len: %d", vurs_len,db_table_roa_count(state.base));
				rwlock_unlock(&state_lock);

			}
			free_vur_nodes(&vurs, &vurs_len);
		}
	}
}

static int
fort_server(void)
{
	int error;
	bool changed;
	pthread_t cc_pipe_listener_thread;
	cc_pipe_queue = mpscq_create(NULL, 65536);
	initialize_logging_fern("rpki_validation.log");
	pthread_create(&cc_pipe_listener_thread, NULL, cc_pipe_listerer, NULL);
	pr_op_info("Main loop: Starting...");

	error = rtr_start();
	if (error)
		return error;

	error = vrps_update(NULL);
	if (error)
	{
		pr_op_err("Main loop: Validation unsuccessful; results unusable.");
		return error;
	}

	// rtr_notify();

	/*
	 * See issue #133.
	 * TODO (#50) Remove this message once the stats server is implemented.
	 */
	pr_op_warn("First validation cycle successfully ended, now you can connect your router(s)");

	do
	{
		pr_op_info("Main loop: Sleeping.");
		sleep(config_get_validation_interval());
		pr_op_info("Main loop: Time to work!");

		error = vrps_update(&changed);
		if (error == -EINTR)
			break;
		if (error)
		{
			pr_op_debug("Main loop: Error %d (%s)", error,
						strerror(abs(error)));
			continue;
		}
		if (changed)
			rtr_notify();
	} while (true);

	rtr_stop();
	return error;
}

/**
 * Shells don't like it when we return values other than 0-255.
 * In fact, bash also has its own meanings for 126-255.
 * (See man 1 bash > EXIT STATUS)
 *
 * This function shifts @error to our exclusive range.
 */
static int
convert_to_result(int error)
{
	if (error == 0)
		return 0; /* Happy path */

	/* -INT_MIN overflows, So handle weird case. */
	if (error == INT_MIN)
		return 125;

	/* Force range 0-127 */
	if (error < 0)
		error = -error;
	error &= 0x7F;

	switch (error)
	{
	case 126:
		return 122;
	case 127:
		return 123;
	case 0:
		return 124; /* was divisible by 128; force error. */
	}
	return error;
}

int main(int argc, char **argv)
{
	int error;

	/* Initializations */

	error = log_setup(false);
	if (error)
		goto just_quit;

	error = thvar_init();
	if (error)
		goto revert_log;
	error = incidence_init();
	if (error)
		goto revert_log;
	error = handle_flags_config(argc, argv);
	if (error)
		goto revert_log;
	error = nid_init();
	if (error)
		goto revert_config;
	error = extension_init();
	if (error)
		goto revert_nid;
	error = http_init();
	if (error)
		goto revert_nid;

	error = relax_ng_init();
	if (error)
		goto revert_http;
	error = vrps_init();
	if (error)
		goto revert_relax_ng;

	/* Meat */

	switch (config_get_mode())
	{
	case STANDALONE:
		error = fort_standalone();
		break;
	case SERVER:
		error = fort_server();
		break;
	case PRINT_FILE:
		error = print_file();
		break;
	}

	/* End */

	vrps_destroy();
revert_relax_ng:
	relax_ng_cleanup();
revert_http:
	http_cleanup();
revert_nid:
	nid_destroy();
revert_config:
	free_rpki_config();
revert_log:
	log_teardown();
just_quit:
	return convert_to_result(error);
}
