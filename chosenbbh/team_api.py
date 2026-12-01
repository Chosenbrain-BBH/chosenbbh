"""Authenticated team and in-app notification routes."""

from fastapi import Depends, HTTPException, Query

from .accounts import AccessDenied
from .team_notifications import TeamNotifications
from .teams import Teams


def install_routes(app, engine, actor):
    teams = Teams(engine)
    notifications = TeamNotifications(engine)

    @app.get("/team")
    def team_summary(user=Depends(actor)):
        return teams.summary(user)

    @app.get("/team-workspace")
    def team_workspace(user=Depends(actor)):
        return teams.workspace(user)

    @app.get("/team-notifications")
    def team_notification_list(limit: int = Query(default=100, ge=1, le=200),
                               user=Depends(actor)):
        return notifications.list(user, limit)

    @app.post("/team-notifications/{notification_id}/read", status_code=204)
    def mark_team_notification_read(notification_id: str, user=Depends(actor)):
        try:
            notifications.mark_read(user, notification_id)
        except AccessDenied:
            raise
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
