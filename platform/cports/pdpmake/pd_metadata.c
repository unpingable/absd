#include "pd_metadata.h"
enum pd_decision
pd_compare(struct pd_metadata target, struct pd_metadata input)
{
    if (target.state == PD_ERROR || input.state == PD_ERROR ||
        target.state == PD_UNSEEN || input.state == PD_UNSEEN)
        return PD_METADATA_ERROR;
    if (input.state == PD_MISSING) return PD_GRAPH_ERROR;
    if (target.state != PD_KNOWN || input.state != PD_KNOWN)
        return PD_REBUILD;
    return input.seconds >= target.seconds ? PD_REBUILD : PD_SKIP;
}
