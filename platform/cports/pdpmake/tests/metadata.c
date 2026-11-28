#include "../pd_metadata.h"
#include <assert.h>
#define M(s,t) ((struct pd_metadata){s,t})
int main(void)
{
    assert(pd_compare(M(PD_MISSING,0),M(PD_KNOWN,100)) == PD_REBUILD);
    assert(pd_compare(M(PD_UNKNOWN,0),M(PD_KNOWN,100)) == PD_REBUILD);
    assert(pd_compare(M(PD_KNOWN,200),M(PD_UNKNOWN,0)) == PD_REBUILD);
    assert(pd_compare(M(PD_KNOWN,100),M(PD_KNOWN,100)) == PD_REBUILD);
    assert(pd_compare(M(PD_KNOWN,100),M(PD_KNOWN,101)) == PD_REBUILD);
    assert(pd_compare(M(PD_KNOWN,200),M(PD_KNOWN,100)) == PD_SKIP);
    assert(pd_compare(M(PD_KNOWN,200),M(PD_KNOWN,199)) == PD_SKIP);
    assert(pd_compare(M(PD_KNOWN,200),M(PD_UNKNOWN,0)) == PD_REBUILD);
    assert(pd_compare(M(PD_KNOWN,200),M(PD_MISSING,0)) == PD_GRAPH_ERROR);
    assert(pd_compare(M(PD_ERROR,0),M(PD_KNOWN,100)) == PD_METADATA_ERROR);
    assert(pd_compare(M(PD_UNSEEN,0),M(PD_KNOWN,100)) == PD_METADATA_ERROR);
    return 0;
}
