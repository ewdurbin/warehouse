# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete

from warehouse import tasks
from warehouse.jwt.models import IssuedJWT
from warehouse.jwt.profile import MAX_LIFETIME_SECONDS


@tasks.task(ignore_result=True, acks_late=True)
def delete_expired_jwts(request):
    """Remove expired registry entries. Authorization checks expiry independently."""
    # A fast cleanup worker must leave slower verifiers time to finish.
    cutoff = datetime.now(UTC) - timedelta(seconds=MAX_LIFETIME_SECONDS)
    result = request.db.execute(
        delete(IssuedJWT)
        .where(IssuedJWT.expires_at <= cutoff)
        .execution_options(synchronize_session=False)
    )
    request.metrics.gauge("warehouse.jwt.expired_tokens_deleted", result.rowcount)
