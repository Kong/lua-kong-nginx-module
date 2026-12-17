/**
 * Copyright 2019-2025 Kong Inc.

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at

 *    http://www.apache.org/licenses/LICENSE-2.0

 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */


#include "ngx_http_lua_kong_directive.h"


/* default variable indexes will be loaded */
static ngx_str_t default_vars[] = {
    ngx_string("args"),
    ngx_string("is_args"),
    ngx_string("uri"),
    ngx_string("bytes_sent"),
    ngx_string("content_type"),
    /* ngx_string("host"), */

    /* http request headers */
    ngx_string("http_authorization"),
    ngx_string("http_cache_control"),
    ngx_string("http_connection"),
    ngx_string("http_host"),
    ngx_string("http_kong_debug"),
    ngx_string("http_proxy"),
    ngx_string("http_proxy_authorization"),
    ngx_string("http_proxy_connection"),
    ngx_string("http_te"),
    ngx_string("http_upgrade"),
    ngx_string("http_via"),

    /* http request headers */
    ngx_string("http_x_forwarded_for"),
    ngx_string("http_x_forwarded_host"),
    ngx_string("http_x_forwarded_path"),
    ngx_string("http_x_forwarded_port"),
    ngx_string("http_x_forwarded_prefix"),
    ngx_string("http_x_forwarded_proto"),

    /* for request-debugging */
    ngx_string("http_x_kong_request_debug"),
    ngx_string("http_x_kong_request_debug_token"),
    ngx_string("http_x_kong_request_debug_log"),

    /* --with-http_ssl_module */
#if (NGX_HTTP_SSL)
    ngx_string("https"),
#endif

    /* --with-http_v2_module */
#if (NGX_HTTP_V2)
    ngx_string("http2"),
#endif

    /* --with-http_realip_module */
#if (NGX_HTTP_REALIP)
    ngx_string("realip_remote_addr"),
    ngx_string("realip_remote_port"),
#endif

    ngx_string("binary_remote_addr"),
    ngx_string("proxy_protocol_server_port"),

    /* ngx_string("remote_addr"), */
    ngx_string("remote_port"),

    /* ngx_string("request"), */
    ngx_string("request_length"),
    ngx_string("request_method"),
    ngx_string("request_time"),
    ngx_string("request_uri"),
    ngx_string("scheme"),
    ngx_string("server_addr"),
    ngx_string("server_port"),

    /* --with-http_ssl_module */
#if (NGX_SSL)
    ngx_string("ssl_cipher"),
    ngx_string("ssl_client_fingerprint"),
    ngx_string("ssl_client_raw_cert"),
    ngx_string("ssl_client_s_dn"),
    ngx_string("ssl_client_verify"),
    ngx_string("ssl_curve"),
    ngx_string("ssl_protocol"),
    ngx_string("ssl_server_name"),
    ngx_string("kong_upstream_ssl_server_raw_cert"),
    ngx_string("kong_upstream_ssl_protocol"),
    ngx_string("kong_upstream_ssl_curve"),
#endif

    ngx_string("upstream_http_connection"),
    ngx_string("upstream_http_trailer"),
    ngx_string("upstream_http_upgrade"),
    ngx_string("upstream_http_via"),
    ngx_string("upstream_status"),

    /* detailed upstream timing vars */
    ngx_string("upstream_start_timestamp_us"),
    ngx_string("upstream_connect_timestamp_us"),
    ngx_string("upstream_request_timestamp_us"),
    ngx_string("upstream_header_timestamp_us"),
    ngx_string("upstream_response_timestamp_us"),

    /* lua-kong-module vars */
    ngx_string("kong_request_id"),
    ngx_string("kong_worker_connections_total"),
    ngx_string("kong_worker_connections_free"),

    ngx_null_string
};


/*
 * index the variable that "value" names, written either as "$name" or as
 * "${name}", the two spellings nginx accepts anywhere a variable appears.
 * Returns NGX_DECLINED when the argument is not a variable at all, leaving
 * the caller to say so about the argument it was reading.
 */

ngx_int_t
ngx_http_lua_kong_variable_index(ngx_conf_t *cf, ngx_str_t *value)
{
    ngx_str_t  name;

    if (value->len < 2 || value->data[0] != (u_char) '$') {
        return NGX_DECLINED;
    }

    name.len = value->len - 1;
    name.data = value->data + 1;

    if (name.data[0] == (u_char) '{') {
        if (name.len < 3 || name.data[name.len - 1] != (u_char) '}') {
            return NGX_DECLINED;
        }

        name.len -= 2;
        name.data++;
    }

    return ngx_http_get_variable_index(cf, &name);
}


static char *
ngx_http_lua_kong_load_default_var_indexes(ngx_conf_t *cf)
{
    ngx_str_t                     *var;
    ngx_int_t                      index;

    for (var = default_vars; var->len; var++) {
        index = ngx_http_get_variable_index(cf, var);

        if (index == NGX_ERROR) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "unable to mark variable \"%V\" as indexed: no memory",
                               var);
            return NGX_CONF_ERROR;
        }
    }

    return NGX_CONF_OK;
}


char *
ngx_http_lua_kong_load_var_index(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t                     *value;
    ngx_int_t                      index;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "default") == 0) {
        return ngx_http_lua_kong_load_default_var_indexes(cf);
    }

    index = ngx_http_lua_kong_variable_index(cf, &value[1]);

    if (index == NGX_DECLINED) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                            "invalid variable name \"%V\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (index == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "unable to mark variable \"%V\" as indexed: no memory",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


ngx_uint_t
ngx_http_lua_kong_ffi_var_load_indexes(ngx_str_t **names)
{
    ngx_uint_t                  i;
    ngx_http_variable_t        *v;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_cycle_get_module_main_conf(ngx_cycle, ngx_http_core_module);

    /* return required size only */
    if (names == NULL) {
        return cmcf->variables.nelts;
    }

    v = cmcf->variables.elts;

    ngx_http_lua_kong_assert(v != NULL);

    for (i = 0; i < cmcf->variables.nelts; i++) {
        ngx_http_lua_kong_assert(v[i].index == i);
        names[i] = &v[i].name;
    }

    return NGX_OK;
}


int
ngx_http_lua_kong_ffi_var_get_by_index(ngx_http_request_t *r, ngx_uint_t index,
    u_char **value, size_t *value_len, char **err)
{
    ngx_http_variable_value_t   *vv;
    ngx_http_core_main_conf_t   *cmcf;

    if (r == NULL) {
        *err = "no request object found";
        return NGX_ERROR;
    }

    if ((r)->connection->fd == (ngx_socket_t) -1) {
        *err = "API disabled in the current context";
        return NGX_ERROR;
    }

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    if (index >= cmcf->variables.nelts) {
        *err = "invalid variable index";
        return NGX_ERROR;
    }

    /*
     * Flushed and not indexed: ngx_http_get_indexed_variable() returns a
     * cached value whenever one is marked valid or not_found, whatever the
     * handler said about caching it. A variable whose answer can still change
     * is then stuck on the first read for the whole request.
     *
     * ngx_http_get_flushed_variable() re-evaluates only the values a handler
     * marked no_cacheable, and returns the cached one for everything else, so
     * nothing that was cacheable is computed twice. This is what ngx.var
     * itself does: ngx_http_get_variable() routes an indexed variable through
     * the flushed accessor.
     */
    vv = ngx_http_get_flushed_variable(r, index);
    if (vv == NULL || vv->not_found) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                "variable value is not found by index %d", index);

        return NGX_DECLINED;
    }

    *value = vv->data;
    *value_len = vv->len;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "get variable value '%v' by index %d", vv, index);

    return NGX_OK;
}


int
ngx_http_lua_kong_ffi_var_set_by_index(ngx_http_request_t *r, ngx_uint_t index,
    u_char *value, size_t value_len, char **err)
{
    u_char                      *p;
    ngx_http_variable_t         *v;
    ngx_http_variable_value_t   *vv;
    ngx_http_core_main_conf_t   *cmcf;

    if (r == NULL) {
        *err = "no request object found";
        return NGX_ERROR;
    }

    if ((r)->connection->fd == (ngx_socket_t) -1) {
        *err = "API disabled in the current context";
        return NGX_ERROR;
    }

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    ngx_http_lua_kong_assert(index < cmcf->variables.nelts);

    v = ((ngx_http_variable_t *) cmcf->variables.elts) + index;

    /*
     * following is slightly modified from
     * openresty/lua-nginx-module/blob/master/src/ngx_http_lua_variable.c
     */

    if (!(v->flags & NGX_HTTP_VAR_CHANGEABLE)) {
        *err = "variable not changeable";
        return NGX_ERROR;
    }

    if (v->set_handler) {
        if (value != NULL && value_len) {
            vv = ngx_palloc(r->pool, sizeof(ngx_http_variable_value_t)
                            + value_len);
            if (vv == NULL) {
                goto nomem;
            }

            p = (u_char *) vv + sizeof(ngx_http_variable_value_t);
            ngx_memcpy(p, value, value_len);
            value = p;

        } else {
            vv = ngx_palloc(r->pool, sizeof(ngx_http_variable_value_t));
            if (vv == NULL) {
                goto nomem;
            }
        }

        if (value == NULL) {
            vv->valid = 0;
            vv->not_found = 1;
            vv->no_cacheable = 0;
            vv->data = NULL;
            vv->len = 0;

        } else {
            vv->valid = 1;
            vv->not_found = 0;
            vv->no_cacheable = 0;

            vv->data = value;
            vv->len = value_len;
        }

        v->set_handler(r, vv, v->data);

        return NGX_OK;
    }

    ngx_http_lua_kong_assert(v->flags & NGX_HTTP_VAR_INDEXED);

    vv = &r->variables[index];

    if (value == NULL) {
        vv->valid = 0;
        vv->not_found = 1;
        vv->no_cacheable = 0;

        vv->data = NULL;
        vv->len = 0;

    } else {
        p = ngx_palloc(r->pool, value_len);
        if (p == NULL) {
            goto nomem;
        }

        ngx_memcpy(p, value, value_len);
        value = p;

        vv->valid = 1;
        vv->not_found = 0;
        vv->no_cacheable = 0;

        vv->data = value;
        vv->len = value_len;
    }

    return NGX_OK;

nomem:

    *err = "no memory";
    return NGX_ERROR;
}


/*
 * nginx caches a variable it did not mark NGX_HTTP_VAR_NOCACHEABLE, on the
 * grounds that what it reads does not change during a request. A request
 * header does change, when Lua rewrites it, and the variables fed by that
 * header then keep answering with what they cached beforehand. ngx.var stays
 * right about this only by accident: a variable nginx never put in
 * variables_hash is read through a prefix lookup that caches nothing.
 * Reading by index caches, so give the caller a way to say that a header it
 * just rewrote has made one of these stale, for this request alone.
 */

int
ngx_http_lua_kong_ffi_var_invalidate_by_index(ngx_http_request_t *r,
    ngx_uint_t index, char **err)
{
    ngx_http_core_main_conf_t   *cmcf;

    if (r == NULL) {
        *err = "no request object found";
        return NGX_ERROR;
    }

    if ((r)->connection->fd == (ngx_socket_t) -1) {
        *err = "API disabled in the current context";
        return NGX_ERROR;
    }

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    if (index >= cmcf->variables.nelts) {
        *err = "invalid variable index";
        return NGX_ERROR;
    }

    r->variables[index].valid = 0;
    r->variables[index].not_found = 0;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "invalidated variable value by index %ui", index);

    return NGX_OK;
}
