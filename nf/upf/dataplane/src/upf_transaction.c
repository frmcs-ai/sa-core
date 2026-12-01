#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "upf_transaction.h"
#include "upf_session_table.h"
#include "upf_qos_meter.h"
#include "upf_pkt_io.h"

static pthread_rwlock_t dataplane_lock = PTHREAD_RWLOCK_INITIALIZER;
typedef struct {
    upf_session_t *live;
    upf_session_t saved;
    upf_qer_meter_t qers[UPF_MAX_QER_PER_SESSION];
    upf_session_meter_t session_meter;
    uint32_t flush_far[UPF_MAX_FAR_PER_SESSION];
    unsigned n_flush;
} modification_t;
static _Thread_local modification_t *current;

void upf_transaction_read_lock(void) { pthread_rwlock_rdlock(&dataplane_lock); }
void upf_transaction_read_unlock(void) { pthread_rwlock_unlock(&dataplane_lock); }
int upf_transaction_active(void) { return current != NULL; }

int upf_transaction_begin(const char *imsi, uint8_t psi)
{
    if (current) return -1;
    modification_t *tx = calloc(1, sizeof(*tx));
    if (!tx) return -1;
    pthread_rwlock_wrlock(&dataplane_lock);
    tx->live = upf_session_get(imsi, psi);
    if (!tx->live) goto fail;
    memcpy(&tx->saved, tx->live, sizeof(tx->saved));
    upf_session_meter_t *sm = upf_session_meter_get(tx->saved.session_idx);
    if (!sm) goto fail;
    tx->session_meter = *sm;
    for (unsigned i = 0; i < UPF_MAX_QER_PER_SESSION; i++) {
        upf_qer_meter_t *qm = upf_qer_meter_get(tx->saved.session_idx, i);
        if (!qm) goto fail;
        tx->qers[i] = *qm;
    }
    current = tx;
    return 0;
fail:
    pthread_rwlock_unlock(&dataplane_lock);
    free(tx);
    return -1;
}

int upf_transaction_defer_flush(uint32_t far_id)
{
    if (!current) return 0;
    for (unsigned i = 0; i < current->n_flush; i++)
        if (current->flush_far[i] == far_id) return 1;
    if (current->n_flush < UPF_MAX_FAR_PER_SESSION)
        current->flush_far[current->n_flush++] = far_id;
    return 1;
}

void upf_transaction_abort(void)
{
    if (!current) return;
    modification_t *tx = current;
    /* No packet reader ran and buffer flushing was deferred, so restoring
     * counters, token buckets and the original buffer pointer loses no data. */
    memcpy(tx->live, &tx->saved, sizeof(tx->saved));
    *upf_session_meter_get(tx->saved.session_idx) = tx->session_meter;
    for (unsigned i = 0; i < UPF_MAX_QER_PER_SESSION; i++)
        *upf_qer_meter_get(tx->saved.session_idx, i) = tx->qers[i];
    current = NULL;
    free(tx);
    pthread_rwlock_unlock(&dataplane_lock);
}

void upf_transaction_commit(void)
{
    if (!current) return;
    modification_t *tx = current;
    current = NULL;
    for (unsigned n = 0; n < tx->n_flush; n++)
        for (unsigned i = 0; i < tx->live->n_far; i++) {
            upf_far_t *far = &tx->live->far[i];
            if (far->far_id == tx->flush_far[n] && far->active && far->action == 1)
                upf_pkt_io_flush_dl_buf(tx->live, far);
        }
    free(tx);
    pthread_rwlock_unlock(&dataplane_lock);
}
