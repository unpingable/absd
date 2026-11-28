/* Restricted port metadata policy. Seconds zero means present, unknown time. */
#ifndef PD_METADATA_H
#define PD_METADATA_H
#include <time.h>
enum pd_state { PD_UNSEEN, PD_MISSING, PD_UNKNOWN, PD_KNOWN, PD_ERROR };
enum pd_decision { PD_SKIP, PD_REBUILD, PD_GRAPH_ERROR, PD_METADATA_ERROR };
struct pd_metadata { enum pd_state state; time_t seconds; };
enum pd_decision pd_compare(struct pd_metadata target, struct pd_metadata input);
#endif
