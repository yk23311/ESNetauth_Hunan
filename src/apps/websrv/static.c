#include "websrv.h"

#include <string.h>

void na_web_static(const na_http_request_in_t* req, na_http_reply_t* res, void* ctx)
{
    const na_web_t* app = ctx;
    if (!na_web_guard(app, req, res, false)) return;
    if (strncmp(req->path, "/api/", 5) == 0) na_web_error(res, 404);
    else if (strcmp(req->path, "/") == 0 || strncmp(req->path, "/assets/", 8) == 0) {
        na_http_serve_static(req, res, app->portal_root, app->config_path);
    } else res->status = 404;
}
