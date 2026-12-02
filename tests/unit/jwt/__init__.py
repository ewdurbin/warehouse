# SPDX-License-Identifier: Apache-2.0

from uuid import UUID

from tests.common.jwt import USER_ID
from warehouse.jwt.claims import SubjectKind, SubjectRef

USER_SUBJECT = SubjectRef(SubjectKind.USER, UUID(USER_ID))
