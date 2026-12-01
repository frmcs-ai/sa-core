/* Real Update URR API, isolated session storage; no EAL/packet-path claim. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "upf_dp_api.h"
#include "upf_session_table.h"
#include "upf_classifier.h"
#include "upf_report.h"

static upf_session_t session;
upf_session_t *upf_session_get(const char *imsi, uint8_t psi)
{ return strcmp(imsi,"001010000000001") == 0 && psi == 1 ? &session : NULL; }
int upf_urr_generate_usage_report(upf_session_t *sess, upf_urr_t *urr,
                                  uint32_t trigger, uint64_t now_ns)
{ (void)sess; (void)urr; (void)trigger; (void)now_ns; return 1; }

int main(void)
{
    session.n_urr=1;
    upf_urr_t *urr=&session.urr[0];
    urr->urr_id=7; urr->active=true;
    urr->vol_ul=123; urr->vol_dl=456; urr->pkt_ul=7; urr->pkt_dl=8;
    assert(upf_dp_update_urr("001010000000001",1,7,2,UPF_TRIGGER_VOLTH,0,500,600,0)==0);
    assert(urr->measurement_method==2 && urr->reporting_trigger==UPF_TRIGGER_VOLTH);
    assert(urr->vol_threshold_ul==500 && urr->vol_threshold_dl==600 && urr->time_threshold==0);
    assert(urr->vol_ul==123 && urr->vol_dl==456 && urr->pkt_ul==7 && urr->pkt_dl==8);
    urr->active=false;
    upf_urr_t before=*urr;
    assert(upf_dp_update_urr("001010000000001",1,7,0,0,0,0,0,0)!=0);
    assert(memcmp(&before,urr,sizeof(before))==0);
    assert(upf_dp_update_urr("001010000000001",1,99,0,0,0,0,0,0)!=0);
    puts("URR counter preservation and inactive-rule rejection passed");
    return 0;
}
