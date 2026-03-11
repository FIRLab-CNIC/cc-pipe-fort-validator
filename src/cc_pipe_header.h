#ifndef CC_PIPE_HEADER_H
#define CC_PIPE_HEADER_H
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>


typedef struct FFIRpkiObject {
  uint8_t object_type;
  char *parent_rc_name;
  char *rc_name;
  void *data;
  size_t data_len;
} FFIRpkiObject;

typedef struct FFIMessage {
  uint8_t message_type;
  void *data;
  size_t data_len;
} FFIMessage;

typedef union FFIIPAddr {
  uint8_t ipv4[4];
  uint8_t ipv6[16];
} FFIIPAddr;

typedef struct FFIIPResource {
  uint8_t resource_type;
  union FFIIPAddr addr;
  uint8_t prefix_len;
  union FFIIPAddr range_end;
} FFIIPResource;

typedef struct FFIVRP {
  uint8_t resource_type;
  union FFIIPAddr addr;
  uint8_t prefix_len;
  uint8_t max_length;
  uint32_t asn;
} FFIVRP;

typedef struct FFIShardingController {
  void *inner;
} FFIShardingController;

typedef struct FFIVUR {
  struct FFIVRP vrp;
  uint8_t action;
} FFIVUR;

/**
 * Creates a new CRL (Certificate Revocation List) object
 */
struct FFIRpkiObject *create_crl(const char *parent_rc_name,
                                 const char *crl_name,
                                 const char *const *crl_data,
                                 size_t crl_data_len,
                                 int64_t validation_ts);

/**
 * Creates a new Manifest object
 */
struct FFIRpkiObject *create_mft(const char *parent_rc_name,
                                 const char *mft_name,
                                 const char *const *mft_data,
                                 size_t mft_data_len,
                                 int64_t validation_ts);

/**
 * Creates a RC RPKI objects validated message
 */
struct FFIMessage *create_rc_rpki_objects_validated_message(const char *rc_name,
                                                            struct FFIRpkiObject *const *objects,
                                                            size_t objects_len);

/**
 * Creates a new Resource Certificate object
 */
struct FFIRpkiObject *create_resource_cert(const char *parent_rc_name,
                                           const char *rc_name,
                                           const struct FFIIPResource *resources,
                                           size_t resources_len,
                                           int64_t validation_ts);

/**
 * Creates a new ROA (Route Origin Authorization) object
 */
struct FFIRpkiObject *create_roa(const char *parent_rc_name,
                                 const char *roa_name,
                                 const struct FFIVRP *vrps,
                                 size_t vrp_count,
                                 int64_t validation_ts);

/**
 * Creates a RPKI objects validated message
 */
struct FFIMessage *create_rpki_objects_validated_message(struct FFIRpkiObject *const *objects,
                                                         const bool *validation_results,
                                                         size_t objects_len);

/**
 * Creates a validation run start message
 */
struct FFIMessage *create_validation_run_start_message(void);

/**
 * Drains free VURs from the manager to the cluster cache
 */
void drain_free_vurs(void *manager, void *cluster_cache);

/**
 * Frees a Manager instance
 */
void free_manager(void *manager);

/**
 * Frees a message
 */
void free_message(struct FFIMessage *message);

/**
 * Frees a RPKI object
 */
void free_rpki_object(struct FFIRpkiObject *obj);

/**
 * Frees a ShardingController instance
 */
void free_sharding_controller(struct FFIShardingController *controller);

/**
 * Frees a list of VRPs
 */
void free_vrps(void **vrps, size_t vrps_len);

/**
 * Frees VUR nodes
 */
void free_vur_nodes(struct FFIVUR **vurs, size_t *vurs_len);

/**
 * Attempts to update the cache with new VURs
 */
void get_vrp_snapshot(struct FFIShardingController *controller,
                      struct FFIVRP **vrps,
                      size_t *vrps_len);

/**
 * Handles a message
 */
bool handle_message(void *manager, struct FFIMessage *message);

int32_t initialize_logging_fern(const char *log_file_path_c);

/**
 * Initializes the Manager
 */
bool manager_init(void *manager);

/**
 * Creates a new cluster cache
 */
void *new_cluster_cache(void);

/**
 * Creates a new Manager instance with the given TALs
 */
void *new_manager(const char *const *tals, size_t tal_count, bool new_algo);

/**
 * Creates a new ShardingController instance
 */
struct FFIShardingController *new_sharding_controller(size_t history_size);

/**
 * Validates RPKI objects for a specific RC
 */
bool rc_rpki_objects_validated(void *manager,
                               const char *rc_name,
                               struct FFIRpkiObject *const *validated_objs,
                               size_t validated_objs_len);

/**
 * Validates a list of RPKI objects
 */
bool rpki_objects_validated(void *manager,
                            struct FFIRpkiObject *const *objects,
                            const bool *valid,
                            size_t objects_len);

/**
 * Attempts to update the cache with new VURs
 */
bool try_to_update_cache(struct FFIShardingController *controller,
                         void *cluster_cache,
                         uint32_t *serial,
                         struct FFIVUR **vurs,
                         size_t *vurs_len);

/**
 * Starts a validation run and returns the serial number
 */
uint32_t validation_run_start(struct FFIShardingController *controller);
#endif // CC_PIPE_HEADER_H
