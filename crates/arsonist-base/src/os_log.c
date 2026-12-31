#include <os/log.h>
#include <stdint.h>

void arsonist_os_log_emit(os_log_t log, uint8_t level, const char *msg) {
    if (log == NULL || msg == NULL) {
        return;
    }
    os_log_with_type(log, (os_log_type_t)level, "%{public}s", msg);
}
