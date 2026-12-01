/* Tests the real transaction implementation with isolated session/meter
 * storage. Does not claim NIC, DPDK EAL or end-to-end forwarding coverage. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "upf_transaction.h"
#include "upf_session_table.h"
#include "upf_qos_meter.h"
#include "upf_pkt_io.h"

static upf_session_t session;
static upf_qer_meter_t qers[UPF_MAX_QER_PER_SESSION];
static upf_session_meter_t meter;
static upf_dl_buf_t buffer;
static unsigned flushes;
static atomic_int attempted, observed;

upf_session_t *upf_session_get(const char *imsi, uint8_t psi)
{ return strcmp(imsi,"001010000000001") == 0 && psi == 1 ? &session : NULL; }
upf_qer_meter_t *upf_qer_meter_get(uint32_t idx, uint8_t qer)
{ return idx == 0 && qer < UPF_MAX_QER_PER_SESSION ? &qers[qer] : NULL; }
upf_session_meter_t *upf_session_meter_get(uint32_t idx)
{ return idx == 0 ? &meter : NULL; }
int upf_pkt_io_flush_dl_buf(upf_session_t *s, upf_far_t *f)
{ assert(s == &session && f->far_id == 7); flushes++; return 1; }

static void *reader(void *unused)
{
    (void)unused;
    atomic_store(&attempted,1);
    upf_transaction_read_lock();
    atomic_store(&observed,session.far[0].action);
    upf_transaction_read_unlock();
    return NULL;
}

int main(void)
{
    session.active = true;
    session.n_far = 1;
    session.far[0].active = true;
    session.far[0].far_id = 7;
    session.far[0].action = 2;
    session.urr[0].vol_ul = 123;
    session.dl_buf = &buffer;
    buffer.count = 1;
    buffer.pkt[0][0] = 0x45;
    memset(qers,0x55,sizeof(qers));
    memset(&meter,0x33,sizeof(meter));
    upf_session_t saved = session;
    upf_qer_meter_t saved_qers[UPF_MAX_QER_PER_SESSION];
    memcpy(saved_qers,qers,sizeof(qers));
    upf_session_meter_t saved_meter = meter;
    assert(upf_transaction_begin("missing",1) < 0);
    assert(upf_transaction_begin("001010000000001",1) == 0);
    assert(upf_transaction_begin("001010000000001",1) < 0);
    session.far[0].action = 1;
    session.urr[0].vol_ul = 0;
    memset(qers,0,sizeof(qers));
    memset(&meter,0,sizeof(meter));
    assert(upf_transaction_defer_flush(7) == 1);
    pthread_t thread;
    assert(pthread_create(&thread,NULL,reader,NULL) == 0);
    while (!atomic_load(&attempted)) {}
    assert(atomic_load(&observed) == 0); /* reader cannot observe tentative FORW */
    upf_transaction_abort();
    assert(pthread_join(thread,NULL) == 0);
    assert(atomic_load(&observed) == 2);
    assert(memcmp(&session,&saved,sizeof(session)) == 0);
    assert(memcmp(qers,saved_qers,sizeof(qers)) == 0);
    assert(memcmp(&meter,&saved_meter,sizeof(meter)) == 0);
    assert(buffer.count == 1 && buffer.pkt[0][0] == 0x45 && flushes == 0);
    assert(upf_transaction_begin("001010000000001",1) == 0);
    session.far[0].action = 1;
    assert(upf_transaction_defer_flush(7) == 1);
    assert(upf_transaction_defer_flush(7) == 1); /* one flush per FAR */
    upf_transaction_commit();
    assert(session.far[0].action == 1 && flushes == 1);
    assert(!upf_transaction_active());
    puts("PFCP native transaction regressions passed");
    return 0;
}
