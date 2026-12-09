# vim:set ft= ts=4 sw=4 et:

use Test::Nginx::Socket::Lua;
use Cwd qw(cwd);

plan tests => repeat_each() * (blocks() * 5) + 2;

my $pwd = cwd();

$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

no_long_string();
#no_diff();

run_tests();

__DATA__

=== TEST 1: lua_kong_load_var_index directive works
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    lua_kong_load_var_index $realip_remote_addr;

--- config
    set $variable_1 'value1';

    location /t {
        content_by_lua_block {
            ngx.say(ngx.var.variable_1)
        }
    }

--- request
GET /t
--- response_body_like
value1

--- error_code: 200
--- no_error_log
[error]
[crit]
[alert]


=== TEST 2: load_indexes API works
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    # this is not required for variable defined by set
    # but set explictly in tests
    lua_kong_load_var_index $variable_2;

    init_by_lua_block {
        local var = require "resty.kong.var"
        _G.t = var.load_indexes()
    }
--- config
    set $variable_2 'value2';

    location /t {
        content_by_lua_block {
            ngx.say(t.variable_2)
        }
    }

--- request
GET /t
--- response_body_like
\d+

--- error_code: 200
--- no_error_log
[error]
[crit]
[alert]

=== TEST 3: patch metatable works for get
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    # this is not required, but set explictly in tests
    lua_kong_load_var_index $variable_3;

    init_by_lua_block {
        local var = require "resty.kong.var"
        -- break original function
        local breakit = function() error("broken") end
        local mt1 = getmetatable(ngx.var)
        mt1.__index = breakit
        mt1.__newindex = breakit

        local var = require "resty.kong.var"
        var.patch_metatable()
    }

--- config
    set $variable_3 'value3';

    location /t {
        content_by_lua_block {
            ngx.say(ngx.var.variable_3)
        }
    }

--- request
GET /t
--- response_body_like
value3

--- error_code: 200
--- error_log
get variable value 'value3' by index
--- no_error_log
[error]
[crit]
[alert]

=== TEST 4: patch metatable works for set
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    # this is not required, but set explictly in tests
    lua_kong_load_var_index $variable_4;

    init_by_lua_block {
        local var = require "resty.kong.var"
        -- break original function
        local breakit = function() error("broken") end
        local mt1 = getmetatable(ngx.var)
        mt1.__index = breakit
        mt1.__newindex = breakit

        local var = require "resty.kong.var"
        var.patch_metatable()
    }

--- config
    set $variable_4 'value4';

    location /t {
        content_by_lua_block {
            ngx.var.variable_4 = "value4_2"
            ngx.say(ngx.var.variable_4)
        }
    }

--- request
GET /t
--- response_body_like
value4_2

--- error_code: 200
--- error_log
get variable value 'value4_2' by index
--- no_error_log
[error]
[crit]
[alert]



=== TEST 5: lua_kong_load_var_index accepts a ${name} variable
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    lua_kong_load_var_index ${realip_remote_addr};

--- config
    set $variable_braced 'braced';

    location /t {
        content_by_lua_block {
            ngx.say(ngx.var.variable_braced)
        }
    }

--- request
GET /t
--- response_body_like
braced

--- error_code: 200
--- no_error_log
[error]
[crit]
[alert]



=== TEST 6: a non-cacheable variable is re-read, not served from the cache
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    lua_kong_load_var_index default;

    init_by_lua_block {
        require("resty.kong.var").load_indexes()
    }

    upstream test_upstream {
        server unix:$TEST_NGINX_HTML_DIR/nginx.sock;
    }

    server {
        listen unix:$TEST_NGINX_HTML_DIR/nginx.sock;
        server_tokens off;

        location / {
            return 200 "ok";
        }
    }

--- config
    location /t {
        # $upstream_status is NGX_HTTP_VAR_NOCACHEABLE, and nothing has
        # proxied yet, so this read caches a not_found for the request
        access_by_lua_block {
            local kvar = require "resty.kong.var"
            ngx.log(ngx.WARN, "early=", tostring(kvar.get("upstream_status")))
        }

        proxy_pass http://test_upstream;

        log_by_lua_block {
            local kvar = require "resty.kong.var"
            ngx.log(ngx.WARN, "late=", tostring(kvar.get("upstream_status")))
        }
    }

--- request
GET /t
--- response_body chomp
ok
--- error_code: 200
--- error_log
early=nil
late=200
--- no_error_log
[crit]



=== TEST 7: patched metatable does not abort JIT traces that read many variables
--- http_config
    lua_package_path "../lua-resty-core/lib/?.lua;lualib/?.lua;;";
    lua_kong_load_var_index $variable_7;

    init_by_lua_block {
        local var = require "resty.kong.var"
        var.patch_metatable()
    }

--- config
    set $variable_7 'value7';

    location /t {
        content_by_lua_block {
            local vmdef = require "jit.vmdef"

            local aborts = 0
            local function on_trace(what, _, _, _, err)
                if what == "abort"
                   and vmdef.traceerr[err] == "loop unroll limit reached"
                then
                    aborts = aborts + 1
                end
            end

            local var = ngx.var

            -- More reads than the LuaJIT loopunroll limit (15) in one trace.
            local function read()
                local n = 0
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                n = n + #var.variable_7
                return n
            end

            jit.attach(on_trace, "trace")
            local total = 0
            for _ = 1, 1000 do
                total = total + read()
            end
            jit.attach(on_trace)

            ngx.say("total: ", total)
            ngx.say("aborts: ", aborts)
        }
    }

--- request
GET /t
--- response_body
total: 120000
aborts: 0
--- error_code: 200
--- no_error_log
[error]
[crit]
[alert]
