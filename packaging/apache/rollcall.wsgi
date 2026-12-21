# SPDX-License-Identifier: AGPL-3.0-only
from rollcall.server.wsgi import create_application

application = create_application("/run/rollcall/https-proxy.sock", listener_uid=0)
