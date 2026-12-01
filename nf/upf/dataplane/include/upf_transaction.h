#ifndef UPF_TRANSACTION_H
#define UPF_TRANSACTION_H

#include <stdint.h>

/* TS 29.244 v19.5.0 §6.3.3.3: a rejected modification must leave the
 * existing context unchanged. Packet readers cannot observe tentative rules. */
void upf_transaction_read_lock(void);
void upf_transaction_read_unlock(void);
int upf_transaction_begin(const char *imsi, uint8_t psi);
void upf_transaction_abort(void);
void upf_transaction_commit(void);
int upf_transaction_active(void);
int upf_transaction_defer_flush(uint32_t far_id);

#endif
