# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit network and repository-local v1 dispatch; never trust caller provenance fields."""
import logging
import sqlite3
import time
from dataclasses import asdict

from rollcall.common.auth_protocol import AuthenticationError, RequestClaim
from rollcall.common import wire
from rollcall.server.reconciliation import AuthorityError, RemovalScope
from rollcall.server.storage import HostSelectionError, StorageError
from rollcall.server.storage_models import SessionKey

LOG = logging.getLogger(__name__)


def _response(operation):
    try:
        result = operation()
        body = wire.success(result)
        wire.encode(body)  # no partial or truncated successful response
        return {"status": 200, "body": body}
    except wire.RemoteError as exc:
        status = exc.status if exc.status in wire.ERRORS else 503
    except wire.LimitExceeded:
        status = 413
    except HostSelectionError as exc:
        status = 409 if exc.ambiguous else 404
    except (AuthenticationError, AuthorityError):
        status = 403
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        status = 400
    except TimeoutError:
        status = 408
    except (StorageError, sqlite3.Error, OSError):
        LOG.warning("Repository operation unavailable")  # never log request/proof/account contents
        status = 503
    except Exception:
        LOG.error("Unexpected repository operation failure")
        status = 500
    return {"status": status, "body": wire.error(status)}


def _error(status):
    return {"status": status, "body": wire.error(status)}


class API:
    def __init__(self, authority, *, clock=lambda: time.time_ns() // 1000):
        self.authority = authority
        self.clock = clock

    def network(self, request):
        def operation():
            wire.object_fields(request, ("route", "body"))
            route, body = request["route"], request["body"]
            if type(route) is not str or route not in wire.NETWORK_ROUTES:
                raise wire.WireError("Invalid route")
            wire.encode(body)
            if route == "/v1/challenges":
                return asdict(self.authority.issue_challenge(wire.construct(RequestClaim, body)))
            if route == "/v1/enrollments":
                wire.encode(body, maximum=32768)
                data = dict(wire.object_fields(body, ("username", "password", "derived_machine_id",
                                                       "public_key", "kind", "attributes")))
                data["attributes"] = wire.attributes(data["attributes"])
                host, ref = self.authority.remote_enroll(at_us=self.clock(), **data)
                return {"host_id": host, "credential_ref": ref}
            nonce, signature, payload = wire.proof(body)
            now = self.clock()
            if route == "/v1/generations":
                wire.object_fields(payload, ("action",))
                if payload["action"] != "open_generation":
                    raise wire.WireError("Invalid generation request")
                return {"generation": self.authority.open_generation(nonce, signature, at_us=now)}
            if route == "/v1/reports":
                return asdict(self.authority.apply_report(nonce, signature, wire.report(payload),
                                                          received_us=now))
            if route == "/v1/queries":
                query = wire.attested_query(payload)
                result = self.authority.remote_query(nonce, signature, query, at_us=now)
                return {"sessions": [asdict(row) for row in result]} if query.query.view == "sessions" else result
            self.authority.update_attributes(nonce, signature, wire.attributes(payload), at_us=now)
            return {}
        if type(request) is dict and type(request.get("route")) is str and request["route"] not in wire.NETWORK_ROUTES:
            return _error(404)
        return _response(operation)

    def local(self, connection, request):
        # REGRESSION GUARD: only the accept-side Unix socket supplies local authority.
        def operation():
            wire.object_fields(request, ("version", "operation", "body"))
            if type(request["version"]) is not int or request["version"] != 1:
                raise wire.WireError("Unsupported local protocol")
            op, body = request["operation"], request["body"]
            now = self.clock()
            if op == "query":
                query = wire.query(body)
                result = self.authority.local_query(connection, query, at_us=now)
                return {"sessions": [asdict(row) for row in result]} if query.view == "sessions" else result
            if op == "remove":
                wire.object_fields(body, ("scope", "reason", "confirm_bulk"))
                scope = dict(wire.object_fields(body["scope"], ("host_id", "key", "owner")))
                if scope["key"] is not None:
                    scope["key"] = wire.construct(SessionKey, scope["key"])
                if scope["owner"] is not None:
                    if type(scope["owner"]) is not list:
                        raise wire.WireError("Invalid owner")
                    scope["owner"] = tuple(scope["owner"])
                removed = self.authority.local_remove(connection, RemovalScope(**scope), reason=body["reason"],
                                                      at_us=now, confirm_bulk=body["confirm_bulk"])
                return {"removed": len(removed)}
            if op == "enroll":
                data = dict(wire.object_fields(body, ("derived_machine_id", "public_key", "reason", "kind",
                                                       "attributes", "confirm_duplicate_machine")))
                data["attributes"] = wire.attributes(data["attributes"])
                host, ref = self.authority.enroll(connection, at_us=now, **data)
                return {"host_id": host, "credential_ref": ref}
            if op == "rotate":
                data = wire.object_fields(body, ("host_id", "public_key", "reason", "kind"))
                return {"credential_ref": self.authority.rotate(connection, at_us=now, **data)}
            if op == "revoke":
                data = wire.object_fields(body, ("host_id", "credential_ref", "reason"))
                self.authority.revoke(connection, at_us=now, **data)
                return {}
            if op == "set_enabled":
                data = wire.object_fields(body, ("host_id", "enabled", "reason"))
                self.authority.set_host_enabled(connection, at_us=now, **data)
                return {}
            if op == "approve_instance":
                data = wire.object_fields(body, ("host_id", "credential_ref", "boot_id", "expected_prior_boot", "reason"))
                self.authority.approve_instance(connection, at_us=now, **data)
                return {}
            if op == "enrollment_status":
                data = wire.object_fields(body, ("host_id",))
                host, refs, hold, approval = self.authority.enrollment_status(connection, **data)
                return {"host": asdict(host), "credentials": refs, "hold": asdict(hold) if hold else None,
                        "approval": asdict(approval) if approval else None}
            raise wire.WireError("Unknown local operation")
        return _response(operation)
