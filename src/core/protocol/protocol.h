#ifndef NA_PROTOCOL_H
#define NA_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NA_ALGO_ID "FAB1DCDE-2D24-41CD-8510-2416DC7854CF"
#define NA_USER_AGENT "CCTP/WinSVR3/1052"
#define NA_OSTAG "Windows 11(26300),64 bit "
#define NA_DEFAULT_PORTAL "175.12.104.1"
#define NA_DEFAULT_PORT 10001

typedef enum { NA_EP_TICKET, NA_EP_AUTH, NA_EP_STATE, NA_EP_KEEP, NA_EP_TERM } na_endpoint_t;

typedef struct {
    const char* ostag;
    const char* local_time;
    const char* gwip;
    const char* mac;
    const char* ipv6;
    const char* ipv4;
    const char* client_id;
    const char* host_name;
    const char* ticket;
    const char* passwd;
    const char* userid;
    const char* excheck_args; /* Serialized XML child elements for keep. */
    const char* reason;
} na_values_t;

void na_local_time_from_ms(uint64_t uptime_ms, char out[10]);
const char* na_endpoint_path(na_endpoint_t ep);
/* The caller frees both returned strings. */
char* na_build_xml(na_endpoint_t ep, const na_values_t* v);
/* Expects local wall time and a lowercase, undelimited MAC. */
char* na_build_dynamic_xml(na_endpoint_t ep, const na_values_t* v);
char* na_xml_tag(const char* xml, const char* tag);
/* A missing field is valid and leaves *value NULL. Invalid or ambiguous fields fail. */
bool na_xml_read_tag(const char* xml, const char* tag, char** value);

#define NA_CODE_MISSING (-1)
#define NA_AUTH_TRANSIENT 102
#define NA_TERM_ALREADY_LOGGED_OUT 14
#define NA_STATE_ALIVE 300

typedef enum { NA_OK, NA_SESSION_INVALID, NA_RETRYABLE, NA_UNKNOWN } na_result_t;
int na_error_code_parse(const char* text, size_t len);
/* Pass nonzero for a completed transport and true for a valid Error-Code header. */
na_result_t na_classify(int curl_ok, long http_code, int error_code, bool header_valid);
bool na_term_confirmed(int error_code);

bool na_portal_host_valid(const char* host);
bool na_client_id_valid(const char* client_id);

#endif
