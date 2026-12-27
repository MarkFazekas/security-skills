"""Pages where colleagues decide about what the assistant asks for."""
from flask import Blueprint, abort, current_app, g, jsonify, request

pages = Blueprint("backoffice", __name__, url_prefix="/backoffice")


@pages.before_request
def colleagues_only():
    # g.user is set from the session by the login of the shop.
    if getattr(g, "user", None) is None or "service" not in g.user.roles:
        abort(403)


@pages.get("/approvals")
def waiting():
    return jsonify(current_app.approvals.waiting())


@pages.post("/approvals/<int:number>")
def decide(number):
    # Only JSON, so that a form on another site cannot send it.
    if not request.is_json or not isinstance(request.json.get("granted"), bool):
        abort(400)
    if not current_app.approvals.decide(number, g.user.id, request.json["granted"]):
        abort(404)
    return "", 204
