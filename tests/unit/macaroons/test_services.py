# SPDX-License-Identifier: Apache-2.0

import base64
import binascii
import datetime as dt
import struct

from uuid import UUID, uuid4

import psycopg
import pymacaroons
import pytest
import sqlalchemy.exc

from pymacaroons.exceptions import MacaroonDeserializationException
from pymacaroons.serializers.binary_serializer import BinarySerializer
from pymacaroons.utils import sign_first_party_caveat
from sqlalchemy.orm import Session

from warehouse.admin.flags import AdminFlag, AdminFlagValue
from warehouse.errors import WarehouseDenied
from warehouse.macaroons import caveats, services
from warehouse.macaroons.models import Macaroon

from ...common.db import Session as FactorySession
from ...common.db.accounts import UserFactory
from ...common.db.oidc import GitHubPublisherFactory


def test_one_complete_v2_macaroon():
    macaroon = pymacaroons.Macaroon(
        location="local",
        identifier="local-id",
        key="local-test",
        version=pymacaroons.MACAROON_V2,
    )
    raw = BinarySerializer().serialize_raw(macaroon)
    encoded = base64.urlsafe_b64encode(raw).decode()
    for text in (encoded, encoded.rstrip("=")):
        assert (
            services.deserialize_raw_macaroon(f"pypi-{text}").signature
            == macaroon.signature
        )

    # Repeating the same signature also defeats a check of the last bytes alone.
    repeated = base64.urlsafe_b64encode(raw + raw).decode()
    for invalid in (repeated, encoded + ",", encoded + " Bearer " + encoded):
        with pytest.raises(services.InvalidMacaroonError):
            services.deserialize_raw_macaroon(f"pypi-{invalid}")


def test_binary_location_fails_before_the_dependency_decodes_it():
    token = pymacaroons.Macaroon(
        location="marker", identifier="id", key="local", version=pymacaroons.MACAROON_V2
    )
    raw = BinarySerializer().serialize_raw(token).replace(b"marker", b"mark\xffr")
    serialized = "pypi-" + base64.urlsafe_b64encode(raw).decode()
    with pytest.raises(services.InvalidMacaroonError, match="location"):
        services.deserialize_raw_macaroon(serialized, for_burn=True)
    with pytest.raises(services.InvalidMacaroonError, match="malformed macaroon"):
        services.deserialize_raw_macaroon(serialized)


def test_operational_packet_failure_propagates(mocker):
    token = pymacaroons.Macaroon(
        identifier="id", key="local", version=pymacaroons.MACAROON_V2
    )
    failure = ValueError("decoder unavailable")
    mocker.patch.object(BinarySerializer, "_parse_packet_v2", side_effect=failure)
    with pytest.raises(ValueError, match="decoder unavailable") as caught:
        services.deserialize_raw_macaroon("pypi-" + token.serialize(), for_burn=True)
    assert caught.value is failure
    with pytest.raises(services.InvalidMacaroonError) as denied:
        services.deserialize_raw_macaroon("pypi-" + token.serialize())
    assert denied.value.__context__ is None


@pytest.mark.parametrize("body", [b"000avid x\n", b"0009cl x\n"])
def test_v1_caveat_fields_require_a_preceding_caveat(body):
    body += b"002fsignature " + b"0" * 32 + b"\n"
    token = "pypi-" + base64.urlsafe_b64encode(body).decode()
    with pytest.raises(services.InvalidMacaroonError):
        services.deserialize_raw_macaroon(token)


@pytest.mark.parametrize("encoded", [" ", "abc!", "local\u00ff"])
def test_malformed_transport_is_an_invalid_macaroon(encoded):
    with pytest.raises(services.InvalidMacaroonError):
        services.deserialize_raw_macaroon("pypi-" + encoded)


def test_complete_legacy_macaroon_round_trips():
    macaroon = pymacaroons.Macaroon(
        location="local", identifier="id", key="test", version=pymacaroons.MACAROON_V1
    )
    macaroon.add_first_party_caveat("test")
    token = "pypi-" + macaroon.serialize()
    assert services.deserialize_raw_macaroon(token).serialize() == macaroon.serialize()


@pytest.mark.parametrize("prefix", [b"0000", b"0004", b"ffff", b"gggg"])
def test_v1_packet_length_bounds(prefix):
    token = "pypi-" + base64.urlsafe_b64encode(prefix + b"id value\n").decode()
    with pytest.raises(services.InvalidMacaroonError):
        services.deserialize_raw_macaroon(token)


@pytest.mark.parametrize(("value", "length"), [(6, False), (32, True)])
def test_v2_packet_uint64_bounds(value, length):
    serializer = services._WholeMacaroonSerializer()
    prefix = b"\x06" if length else b""
    suffix = b"0" * 32 if length else b"\x20" + b"0" * 32
    start = bytes([value | 0x80])
    allowed = prefix + start + b"\x80" * 8 + b"\x00" + suffix
    assert serializer._parse_packet_v2(allowed)[1].field_type == 6
    for overflow in (b"\x80\x00", b"\x02"):
        invalid = prefix + start + b"\x80" * 8 + overflow + suffix
        with pytest.raises(ValueError, match="varint"):
            serializer._parse_packet_v2(invalid)
        compact = base64.urlsafe_b64encode(b"\x02" + invalid).decode()
        with pytest.raises(services.InvalidMacaroonError):
            services.deserialize_raw_macaroon("pypi-" + compact)


@pytest.mark.parametrize(
    "body",
    [
        b"0",
        b"0z00",
        b"0009abcd\n",
        b"0009cid x",
        b"000acid x\n",
        b"0010signature x\n",
        b"002fsignature " + b"x" * 32 + b"\n" + b"0009cid x",
    ],
)
def test_rejects_incomplete_or_misplaced_v1_packets(body):
    token = "pypi-" + base64.urlsafe_b64encode(body).decode()
    with pytest.raises(services.InvalidMacaroonError):
        services.deserialize_raw_macaroon(token)


def test_invalid_identifier_discards_credential_bytes():
    token = pymacaroons.Macaroon(
        identifier=b"\xffprivate-marker", key="local", version=pymacaroons.MACAROON_V2
    )
    with pytest.raises(services.InvalidMacaroonError, match="identifier") as error:
        services._decode_identifier(token)
    assert error.value.__cause__ is None
    assert error.value.__context__ is None


def test_malformed_packet_does_not_escape_in_exception_chain():
    field = b"unknown local-test-marker\n"
    packet = f"{len(field) + 4:04x}".encode() + field
    token = "pypi-" + base64.urlsafe_b64encode(packet).decode()
    with pytest.raises(services.InvalidMacaroonError) as failure:
        services.deserialize_raw_macaroon(token)
    assert failure.value.__cause__ is None
    assert failure.value.__context__ is None


def test_database_macaroon_factory(db_request):
    service = services.database_macaroon_factory(None, db_request)
    assert service.db is db_request.db


class TestDatabaseMacaroonService:
    def test_creation(self, mocker):
        session = mocker.sentinel.session
        service = services.DatabaseMacaroonService(session)

        assert service.db is session

    @pytest.mark.parametrize(
        ("raw_macaroon", "result"),
        [
            (None, None),
            ("noprefixhere", None),
            ("invalid:prefix", None),
            ("pypi-validprefix", "validprefix"),
        ],
    )
    def test_extract_raw_macaroon(self, raw_macaroon, result):
        assert services._extract_raw_macaroon(raw_macaroon) == result

    def test_find_macaroon_invalid_uuid(self, macaroon_service):
        assert macaroon_service.find_macaroon("foobar") is None

    def test_find_macaroon_missing_macaroon(self, macaroon_service):
        assert macaroon_service.find_macaroon(str(uuid4())) is None

    def test_find_macaroon_urn(self, macaroon_service):
        assert macaroon_service.find_macaroon(uuid4().urn) is None

    def test_find_macaroon(self, user_service, macaroon_service):
        user = UserFactory.create()
        _, macaroon = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )

        dm = macaroon_service.find_macaroon(str(macaroon.id))

        assert isinstance(dm, Macaroon)
        assert macaroon.id == dm.id
        assert macaroon.user == user

    def test_verify_signature_only_oidc(self, macaroon_service):
        publisher = GitHubPublisherFactory.create()
        claims = {"sha": "somesha", "ref": "someref"}
        (
            serialized,
            macaroon,
        ) = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.OIDCPublisher(oidc_publisher_id=str(publisher.id))],
            oidc_publisher_id=publisher.id,
            additional=claims,
        )

        dm = macaroon_service.verify_signature_only(serialized)

        assert isinstance(dm, Macaroon)
        assert macaroon.id == dm.id
        assert macaroon.oidc_publisher == publisher
        assert macaroon.additional == claims

    @pytest.mark.parametrize(
        "raw_macaroon",
        [
            "pypi-aaaa",  # Invalid macaroon
            # Macaroon properly formatted but not found.
            # The string is purposely cut to avoid triggering the github token
            # disclosure feature that this very function implements.
            (
                "py"
                "pi-AgEIcHlwaS5vcmcCJGQ0ZDhhNzA2LTUxYTEtNDg0NC1hNDlmLTEyZDRiYzNkYjZmOQAABi"
                "D6hJOpYl9jFI4jBPvA8gvV1mSu1Ic3xMHmxA4CSA2w_g"
            ),
            # Macaroon that is malformed and has an invalid (non utf-8) identifier
            # The string is purposely cut to avoid triggering the github token
            # disclosure feature that this very function implements.
            (
                "py"
                "pi-MDAwZWxvY2F0aW9uIAowMDM0aWRlbnRpZmllciBhmTAyMWY0YS0xYWQzLTQ3OGEtYjljZi1"
                "kMDU1NTkyMGYxYzcKMDAwZnNpZ25hdHVyZSAK"
            ),
        ],
    )
    def test_verify_signature_only_not_found_or_invalid(
        self, macaroon_service, raw_macaroon
    ):
        with pytest.raises(services.InvalidMacaroonError):
            macaroon_service.verify_signature_only(raw_macaroon)

    def test_find_userid_no_macaroon(self, macaroon_service):
        assert macaroon_service.find_userid(None) is None

    def test_find_userid_invalid_macaroon(self, macaroon_service):
        raw_macaroon = pymacaroons.Macaroon(
            location="fake location",
            identifier=str(uuid4()),
            key=b"fake key",
            version=pymacaroons.MACAROON_V2,
        ).serialize()
        raw_macaroon = f"pypi-{raw_macaroon}"

        assert macaroon_service.find_userid(raw_macaroon) is None

    @pytest.mark.parametrize(
        "raw_macaroon",
        [
            "pypi-thiswillnotdeserialize",
            # Macaroon that is malformed and has an invalid (non utf-8) identifier
            # The string is purposely cut to avoid triggering the github token
            # disclosure feature that this very function implements.
            (
                "py"
                "pi-MDAwZWxvY2F0aW9uIAowMDM0aWRlbnRpZmllciBhmTAyMWY0YS0xYWQzLTQ3OGEtYjljZi1"
                "kMDU1NTkyMGYxYzcKMDAwZnNpZ25hdHVyZSAK"
            ),
        ],
    )
    def test_find_userid_malformed_macaroon(self, macaroon_service, raw_macaroon):
        assert macaroon_service.find_userid(raw_macaroon) is None

    def test_find_userid_valid_macaroon_trailinglinebreak(self, macaroon_service):
        user = UserFactory.create()
        raw_macaroon, _ = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.ProjectName(normalized_names=["foo"])],
            user_id=user.id,
        )
        assert macaroon_service.find_userid(f"{raw_macaroon}\n") == user.id

    def test_find_userid_oidc_macaroon(self, macaroon_service):
        publisher = GitHubPublisherFactory.create()
        (
            raw_macaroon,
            _,
        ) = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.OIDCPublisher(oidc_publisher_id=str(publisher.id))],
            oidc_publisher_id=publisher.id,
        )
        assert macaroon_service.find_userid(raw_macaroon) is None

    def test_find_userid(self, macaroon_service):
        user = UserFactory.create()
        raw_macaroon, _ = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )
        user_id = macaroon_service.find_userid(raw_macaroon)

        assert user.id == user_id

    def test_verify_unprefixed_macaroon(self, macaroon_service, mocker):
        raw_macaroon = pymacaroons.Macaroon(
            location="fake location",
            identifier=str(uuid4()),
            key=b"fake key",
            version=pymacaroons.MACAROON_V2,
        ).serialize()

        with pytest.raises(
            services.InvalidMacaroonError, match="malformed or nonexistent macaroon"
        ):
            macaroon_service.verify(
                raw_macaroon,
                mocker.sentinel.request,
                mocker.sentinel.context,
                mocker.sentinel.permissions,
            )

    def test_verify_no_macaroon(self, macaroon_service, mocker):
        raw_macaroon = pymacaroons.Macaroon(
            location="fake location",
            identifier=str(uuid4()),
            key=b"fake key",
            version=pymacaroons.MACAROON_V2,
        ).serialize()
        raw_macaroon = f"pypi-{raw_macaroon}"

        with pytest.raises(
            services.InvalidMacaroonError, match="deleted or nonexistent macaroon"
        ):
            macaroon_service.verify(
                raw_macaroon,
                mocker.sentinel.request,
                mocker.sentinel.context,
                mocker.sentinel.permissions,
            )

    def test_verify_invalid_macaroon(
        self, mocker, db_request, user_service, macaroon_service
    ):
        user = UserFactory.create()
        raw_macaroon, _ = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )

        verify = mocker.patch.object(
            caveats, "verify", autospec=True, return_value=WarehouseDenied("foo")
        )

        request = db_request
        context = mocker.sentinel.context
        permissions = mocker.sentinel.permissions

        with pytest.raises(services.InvalidMacaroonError, match="foo"):
            macaroon_service.verify(raw_macaroon, request, context, permissions)
        verify.assert_called_once_with(
            mocker.ANY, mocker.ANY, request, context, permissions
        )

    def test_deserialize_raw_macaroon_when_none(self, mocker):
        _extract_func = mocker.patch.object(
            services, "_extract_raw_macaroon", autospec=True, return_value=None
        )

        with pytest.raises(
            services.InvalidMacaroonError, match="malformed or nonexistent macaroon"
        ):
            services.deserialize_raw_macaroon(None)

        _extract_func.assert_called_once_with(None)

    @pytest.mark.parametrize(
        "error",
        [
            IndexError(),
            TypeError(),
            UnicodeDecodeError("utf8", b"\xff", 0, 1, "bad"),
            ValueError(),
            binascii.Error(),
            struct.error(),
            RuntimeError(),
            Exception(),
        ],
    )
    def test_deserializer_failure_surfaces(self, mocker, error):
        mocker.patch.object(pymacaroons.Macaroon, "deserialize", side_effect=error)
        with pytest.raises(type(error)) as caught:
            services.deserialize_raw_macaroon("pypi-local", for_burn=True)
        assert caught.value is error
        with pytest.raises(services.InvalidMacaroonError) as denied:
            services.deserialize_raw_macaroon("pypi-local")
        assert denied.value.__context__ is None

    def test_deserializer_rejects_invalid_input(self, mocker):
        mocker.patch.object(
            pymacaroons.Macaroon,
            "deserialize",
            side_effect=MacaroonDeserializationException(),
        )
        with pytest.raises(services.InvalidMacaroonError) as caught:
            services.deserialize_raw_macaroon("pypi-local")
        assert caught.value.__context__ is None

    def test_burn_rejects_binary_caveat_without_retaining_it(
        self, macaroon_service, user_macaroon
    ):
        raw, model = user_macaroon
        token = services.deserialize_raw_macaroon(raw)
        predicate = b"\xffprivate-marker"
        token.caveats.append(
            pymacaroons.Caveat(caveat_id=predicate, version=token.version)
        )
        token.signature = sign_first_party_caveat(
            binascii.unhexlify(token.signature_bytes), predicate
        )
        with pytest.raises(
            services.InvalidMacaroonError, match="Invalid signature"
        ) as error:
            macaroon_service.verify_signature_only("pypi-" + token.serialize())
        assert error.value.__context__ is None
        assert macaroon_service.verify_signature_only(raw) == model

    def test_burn_accepts_literal_replacement_character(
        self, macaroon_service, user_macaroon
    ):
        raw, model = user_macaroon
        token = services.deserialize_raw_macaroon(raw)
        token.add_first_party_caveat("\ufffd")
        assert (
            macaroon_service.verify_signature_only("pypi-" + token.serialize()) == model
        )

    def test_burn_surfaces_stored_key_codec_error(
        self, mocker, macaroon_service, user_macaroon
    ):
        raw, _ = user_macaroon
        failure = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "key backend")
        mocker.patch.object(
            pymacaroons.verifier, "generate_derived_key", side_effect=failure
        )
        with pytest.raises(UnicodeDecodeError) as caught:
            macaroon_service.verify_signature_only(raw, for_burn=True)
        assert caught.value is failure
        with pytest.raises(services.InvalidMacaroonError) as denied:
            macaroon_service.verify_signature_only(raw)
        assert denied.value.__context__ is None

    def test_burn_requires_first_party_caveats(self, macaroon_service, user_macaroon):
        raw, model = user_macaroon
        token = services.deserialize_raw_macaroon(raw)
        token.add_third_party_caveat("local", "discharge", "condition")
        with pytest.raises(services.InvalidMacaroonError, match="Invalid signature"):
            macaroon_service.verify_signature_only("pypi-" + token.serialize())
        assert macaroon_service.verify_signature_only(raw) == model

    def test_verify_malformed_macaroon(self, macaroon_service):
        with pytest.raises(services.InvalidMacaroonError):
            macaroon_service.verify("pypi-thiswillnotdeserialize", None, None, None)

    def test_verify_valid_macaroon(self, mocker, db_request, macaroon_service):
        user = UserFactory.create()
        raw_macaroon, dm = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )

        # Add a database only caveat that has not been embedded into the macaroon
        dm.caveats = [*dm.caveats, caveats.Expiration(expires_at=5, not_before=2)]

        verify = mocker.patch.object(
            caveats, "verify", autospec=True, return_value=True
        )

        request = db_request
        context = mocker.sentinel.context
        permissions = mocker.sentinel.permissions

        assert macaroon_service.verify(raw_macaroon, request, context, permissions)
        verify.assert_called_once_with(
            mocker.ANY, dm.key, request, context, permissions
        )

        # Ensure that the macaroon that was verified is what was expected.
        vm = verify.call_args.args[0]
        assert vm.location == "fake location"
        assert vm.identifier == str(dm.id).encode("utf8")
        assert [c.to_dict() for c in vm.caveats] == [
            # The embedded RequestUser caveat
            {
                "cid": f'[3,"{user.id!s}"]',
                "cl": None,
                "vid": None,
            },
            # The database stored RequestUser caveat
            {
                "cid": f'[3,"{user.id!s}"]',
                "cl": None,
                "vid": None,
            },
            # The database stored Expiration caveat
            {"cid": "[0,5,2]", "cl": None, "vid": None},
        ]

    @pytest.fixture
    def user_macaroon(self, macaroon_service):
        """A user-scoped macaroon, as a (raw, database model) pair."""
        user = UserFactory.create()
        return macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )

    def test_verify_records_first_use(
        self, mocker, db_request, macaroon_service, user_macaroon
    ):
        raw_macaroon, dm = user_macaroon
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)
        record_first_use = mocker.spy(macaroon_service, "_record_first_use")

        macaroon_service.verify(
            raw_macaroon, db_request, mocker.sentinel.context, mocker.sentinel.perm
        )

        record_first_use.assert_called_once_with(dm)
        # Set on the loaded macaroon too, so later checks in this request skip
        # both writes.
        assert dm.last_used is not None

    @pytest.mark.parametrize(
        "error",
        [
            # Pool checkout timeout, raised by SQLAlchemy itself.
            sqlalchemy.exc.TimeoutError("QueuePool limit reached"),
            # Driver errors, which warehouse.db.unwrap_dbapi_exceptions re-raises
            # unwrapped.
            psycopg.OperationalError("connection reset"),
        ],
    )
    def test_verify_first_use_failure_falls_back(
        self, mocker, db_request, macaroon_service, user_macaroon, error
    ):
        raw_macaroon, dm = user_macaroon
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)
        mocker.patch.object(
            macaroon_service,
            "_record_first_use",
            autospec=True,
            side_effect=error,
        )

        assert macaroon_service.verify(
            raw_macaroon, db_request, mocker.sentinel.context, mocker.sentinel.perm
        )

        db_request.metrics.increment.assert_any_call(
            "warehouse.macaroon.verify.first_use_failed"
        )
        db_request.db.refresh(dm)
        assert dm.last_used is not None

    @pytest.mark.parametrize("read_only", [True, False])
    def test_verify_skips_first_use(
        self, mocker, db_request, macaroon_service, user_macaroon, read_only
    ):
        raw_macaroon, dm = user_macaroon
        if read_only:
            db_request.db.get(AdminFlag, AdminFlagValue.READ_ONLY.value).enabled = True
        else:
            dm.last_used = dt.datetime.now()
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)
        record_first_use = mocker.spy(macaroon_service, "_record_first_use")

        macaroon_service.verify(
            raw_macaroon, db_request, mocker.sentinel.context, mocker.sentinel.perm
        )

        record_first_use.assert_not_called()

    def test_verify_skips_first_use_for_oidc(
        self, mocker, db_request, macaroon_service
    ):
        publisher = GitHubPublisherFactory.create()
        raw_macaroon, _ = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.OIDCPublisher(oidc_publisher_id=str(publisher.id))],
            oidc_publisher_id=publisher.id,
        )
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)
        record_first_use = mocker.spy(macaroon_service, "_record_first_use")

        macaroon_service.verify(
            raw_macaroon, db_request, mocker.sentinel.context, mocker.sentinel.perm
        )

        record_first_use.assert_not_called()

    def test_verify_first_use_survives_rollback(self, mocker, app_config):
        """
        The first use is committed on its own connection, so it is kept when
        the request's transaction rolls back.

        Test data normally never leaves the test's own transaction, where that
        connection can't see it, so this test commits its own rows.
        """
        engine = app_config.registry["sqlalchemy.engine"]
        setup = FactorySession(bind=engine)
        user = UserFactory.create()
        raw_macaroon, dm = services.DatabaseMacaroonService(setup).create_macaroon(
            "fake location", "fake description", [], user_id=user.id
        )
        setup.commit()

        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)
        request = mocker.Mock()
        request.flags.enabled.return_value = False
        try:
            with Session(bind=engine) as session:
                assert services.DatabaseMacaroonService(session).verify(
                    raw_macaroon, request, mocker.sentinel.context, "upload"
                )
                session.rollback()

            with Session(bind=engine) as check:
                assert check.get(Macaroon, dm.id).last_used is not None
        finally:
            setup.delete(dm)
            setup.delete(user)
            setup.commit()
            FactorySession.remove()

    def test_verify_records_unattenuated_macaroon(
        self, mocker, db_request, macaroon_service, user_macaroon
    ):
        raw_macaroon, _ = user_macaroon
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)

        macaroon_service.verify(
            raw_macaroon,
            db_request,
            mocker.sentinel.context,
            mocker.sentinel.permission,
        )

        db_request.metrics.increment.assert_any_call(
            "warehouse.macaroon.verify.attenuated", tags=["attenuated:false"]
        )

    def test_verify_records_attenuated_macaroon(
        self, mocker, db_request, macaroon_service, user_macaroon
    ):
        raw_macaroon, _ = user_macaroon
        # Attenuate the macaroon the way an end user would, without telling us.
        m = services.deserialize_raw_macaroon(raw_macaroon)
        m.add_first_party_caveat(
            caveats.serialize(caveats.Expiration(expires_at=10, not_before=0))
        )
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)

        macaroon_service.verify(
            f"pypi-{m.serialize()}",
            db_request,
            mocker.sentinel.context,
            mocker.sentinel.permission,
        )

        db_request.metrics.increment.assert_any_call(
            "warehouse.macaroon.verify.attenuated", tags=["attenuated:true"]
        )
        db_request.metrics.increment.assert_any_call(
            "warehouse.macaroon.verify.attenuation_kind", tags=["caveat:Expiration"]
        )

    def test_verify_records_macaroon_without_stored_caveats(
        self, mocker, db_request, macaroon_service, user_macaroon
    ):
        """Macaroons issued before we stored caveats have nothing to compare to."""
        raw_macaroon, dm = user_macaroon
        dm.caveats = []
        mocker.patch.object(caveats, "verify", autospec=True, return_value=True)

        macaroon_service.verify(
            raw_macaroon,
            db_request,
            mocker.sentinel.context,
            mocker.sentinel.permission,
        )

        db_request.metrics.increment.assert_any_call(
            "warehouse.macaroon.verify.attenuated", tags=["attenuated:unknown"]
        )

    def test_verify_records_nothing_for_invalid_macaroon(
        self, mocker, db_request, macaroon_service, user_macaroon
    ):
        """Anyone can present a macaroon, so only verified ones are counted."""
        raw_macaroon, _ = user_macaroon
        mocker.patch.object(
            caveats, "verify", autospec=True, return_value=WarehouseDenied("foo")
        )

        with pytest.raises(services.InvalidMacaroonError):
            macaroon_service.verify(
                raw_macaroon,
                db_request,
                mocker.sentinel.context,
                mocker.sentinel.permission,
            )

        assert not [
            call
            for call in db_request.metrics.increment.call_args_list
            if call.args[0].startswith("warehouse.macaroon.verify.attenuat")
        ]

    def test_verify_signature_only(
        self,
        user_macaroon,
        macaroon_service,
    ):
        """
        We can verify a signature on a macaroon without contextually evaluating its
        caveats.
        """
        raw_macaroon, db_macaroon = user_macaroon

        assert macaroon_service.verify_signature_only(raw_macaroon) == db_macaroon

    def test_verify_signature_only_attenuated(
        self,
        user_macaroon,
        macaroon_service,
    ):
        """
        A macaroon attenuated by someone else resolves to the macaroon we issued,
        even when the added caveat would fail full verification.
        """
        raw_macaroon, db_macaroon = user_macaroon
        m = services.deserialize_raw_macaroon(raw_macaroon)
        m.add_first_party_caveat(
            caveats.serialize(caveats.Expiration(expires_at=10, not_before=0))
        )

        assert (
            macaroon_service.verify_signature_only(f"pypi-{m.serialize()}")
            == db_macaroon
        )

    def test_verify_signature_only_nonexistent(
        self,
        user_macaroon,
        macaroon_service,
    ):
        """
        Verifying only the signature on a macaroon fails if the macaroon doesn't
        exist in the DB.
        """

        raw_macaroon, db_macaroon = user_macaroon

        # Delete the macaroon so that lookup fails.
        macaroon_service.delete_macaroon(str(db_macaroon.id))

        with pytest.raises(services.InvalidMacaroonError, match="Macaroon not found"):
            macaroon_service.verify_signature_only(raw_macaroon)

    def test_verify_signature_only_invalid(
        self,
        user_macaroon,
        macaroon_service,
    ):
        """
        Verifying only the signature fails if the signature doesn't match.
        """

        raw_macaroon, db_macaroon = user_macaroon

        # Sanity check: the signature matches.
        assert macaroon_service.verify_signature_only(raw_macaroon) == db_macaroon

        # Replace the DB-side key so that the signature cannot possibly match.
        db_macaroon.key = b"banana"

        with pytest.raises(
            services.InvalidMacaroonError, match="Invalid signature"
        ) as error:
            macaroon_service.verify_signature_only(raw_macaroon)
        assert error.value.__context__ is None
        assert error.value.__cause__ is None

    def test_verify_signature_only_unsupported_version(self, macaroon_service):
        macaroon = pymacaroons.Macaroon(
            identifier=str(uuid4()),
            key=b"fake key",
            version=pymacaroons.MACAROON_V1,
        )

        with pytest.raises(services.InvalidMacaroonError, match="unsupported macaroon"):
            macaroon_service.verify_signature_only(f"pypi-{macaroon.serialize()}")

    def test_verify_signature_only_invalid_identifier(self, macaroon_service):
        macaroon = pymacaroons.Macaroon(
            location="fake location",
            identifier=b"\xff",
            key=b"fake key",
            version=pymacaroons.MACAROON_V2,
        )

        with pytest.raises(
            services.InvalidMacaroonError, match="malformed macaroon identifier"
        ):
            macaroon_service.verify_signature_only(f"pypi-{macaroon.serialize()}")

    def test_revoke_publisher_macaroon(self, macaroon_service):
        publisher = GitHubPublisherFactory()
        _, token = macaroon_service.create_macaroon(
            "example.org", "local trial", [], oidc_publisher_id=str(publisher.id)
        )
        assert not macaroon_service.revoke_publisher_macaroon(token.id, uuid4())
        assert macaroon_service.revoke_publisher_macaroon(token.id, publisher.id)
        assert not macaroon_service.revoke_publisher_macaroon(token.id, publisher.id)

    def test_delete_macaroon(self, user_service, macaroon_service):
        user = UserFactory.create()
        _, macaroon = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [caveats.RequestUser(user_id=str(user.id))],
            user_id=user.id,
        )
        macaroon_id = str(macaroon.id)

        macaroon_service.delete_macaroon(macaroon_id)

        assert macaroon_service.find_macaroon(macaroon_id) is None

    def test_delete_macaroon_no_macaroon(self, macaroon_service):
        assert macaroon_service.delete_macaroon("no such macaroon") is None

    def test_get_macaroon_by_description_no_macaroon(self, macaroon_service):
        user = UserFactory.create()
        assert (
            macaroon_service.get_macaroon_by_description(user.id, "no such description")
            is None
        )

    def test_get_macaroon_by_description(self, macaroon_service):
        user = UserFactory.create()
        _, macaroon = macaroon_service.create_macaroon(
            "fake location",
            "fake description",
            [
                caveats.ProjectName(normalized_names=["foo", "bar"]),
                caveats.Expiration(expires_at=10, not_before=5),
            ],
            user_id=user.id,
        )

        dm = macaroon_service.find_macaroon(str(macaroon.id))

        assert (
            macaroon_service.get_macaroon_by_description(user.id, macaroon.description)
            == dm
        )

    def test_errors_with_wrong_caveats(self, macaroon_service):
        user = UserFactory.create()

        with pytest.raises(
            TypeError, match="scopes must be a list of Caveat instances"
        ):
            macaroon_service.create_macaroon(
                "fake location",
                "fake description",
                [{"version": 1, "permissions": "user"}],
                user_id=user.id,
            )


def _token(
    packets: list[tuple[int, bytes | None]],
    keep: int | None = None,
    extra: bytes = b"",
) -> str:
    """
    Build a `pypi-` token from raw v2 packets, however malformed, appending
    `extra` bytes verbatim and optionally keeping only the first `keep`
    characters of its base64 body.
    """
    serializer = BinarySerializer()
    data = bytearray([pymacaroons.MACAROON_V2])
    for field_type, payload in packets:
        serializer._append_packet(data, field_type, payload)
    data.extend(extra)

    body = base64.urlsafe_b64encode(bytes(data)).decode().rstrip("=")
    return "pypi-" + (body if keep is None else body[:keep])


_HEADER = [
    (BinarySerializer._LOCATION, b"pypi.org"),
    (BinarySerializer._IDENTIFIER, b"02ede3fe-dc00-45b9-9a13-9f16ad1c454d"),
    (BinarySerializer._EOS, None),
]


class TestDeserializePartialMacaroon:
    def test_truncated_mid_caveat(self):
        """A token cut off inside its first caveat, as a leak report would carry."""
        token = _token(
            [
                *_HEADER,
                (BinarySerializer._IDENTIFIER, b'[3,"%s"]' % (b"a" * 36)),
                (BinarySerializer._EOS, None),
            ],
            keep=75,
        )

        partial = services.deserialize_partial_macaroon(token)

        assert partial == services.PartialMacaroon(
            location="pypi.org",
            identifier="02ede3fe-dc00-45b9-9a13-9f16ad1c454d",
            identifier_complete=True,
            caveats=['[3," (truncated, 42 bytes declared)'],
            signature=None,
        )

    @pytest.mark.parametrize(
        ("suffix", "where"),
        [("\n", "a trailing newline"), (" ", "a trailing space"), ("\r\n", "a CRLF")],
    )
    def test_whitespace_around_the_token(self, suffix, where):
        """A pasted token brings whitespace with it, which is not data."""
        token = _token(
            [
                *_HEADER,
                (BinarySerializer._IDENTIFIER, b'[3,"%s"]' % (b"a" * 36)),
                (BinarySerializer._EOS, None),
            ],
            keep=75,
        )

        assert services.deserialize_partial_macaroon(
            token + suffix
        ) == services.deserialize_partial_macaroon(token)

    def test_truncated_mid_identifier(self):
        """A half-read identifier is no use for a lookup."""
        partial = services.deserialize_partial_macaroon(_token(_HEADER, keep=24))

        assert partial == services.PartialMacaroon(
            location="pypi.org",
            identifier="02ede (truncated, 36 bytes declared)",
            identifier_complete=False,
        )

    def test_truncated_before_any_payload(self):
        """A packet header with no payload after it still names a length."""
        partial = services.deserialize_partial_macaroon(_token(_HEADER, keep=4))

        assert partial == services.PartialMacaroon(
            location="(truncated, 8 bytes declared)"
        )

    def test_truncated_mid_packet_header(self):
        """A cut inside a packet's own varints ends the read."""
        token = _token([(BinarySerializer._LOCATION, b"pypi.org")], keep=3)

        assert services.deserialize_partial_macaroon(token) is None

    def test_long_caveat_uses_multibyte_length(self):
        """A payload over 127 bytes declares its length in two varint bytes."""
        token = _token(
            [
                *_HEADER,
                (BinarySerializer._IDENTIFIER, b'[1,["%s"]]' % (b"a" * 200)),
                (BinarySerializer._EOS, None),
            ],
            keep=80,
        )

        partial = services.deserialize_partial_macaroon(token)

        assert partial.caveats == ['[1,["aa (truncated, 208 bytes declared)']

    def test_malformed_header_still_yields_caveats_and_signature(self):
        """A whole macaroon that will not deserialize still gives up its fields."""
        token = _token(
            [
                (BinarySerializer._LOCATION, b"pypi.org"),
                (BinarySerializer._EOS, None),  # no identifier: invalid header
                (BinarySerializer._IDENTIFIER, b"\xff\xfe"),
                (BinarySerializer._EOS, None),
                (BinarySerializer._EOS, None),
                (BinarySerializer._SIGNATURE, bytes(range(4))),
            ]
        )

        with pytest.raises(services.InvalidMacaroonError):
            services.deserialize_raw_macaroon(token)

        assert services.deserialize_partial_macaroon(token) == services.PartialMacaroon(
            location="pypi.org",
            identifier=None,
            caveats=["fffe"],  # not valid UTF-8, so shown as hex
            signature="00010203",
        )

    def test_third_party_caveat_fields_are_ignored(self):
        """A third party caveat's location and key id have nothing to show."""
        token = _token(
            [
                *_HEADER,
                (BinarySerializer._LOCATION, b"elsewhere.example"),
                (BinarySerializer._IDENTIFIER, b"who knows"),
                (BinarySerializer._VID, b"key id"),
                (BinarySerializer._EOS, None),
            ]
        )

        partial = services.deserialize_partial_macaroon(token)

        assert partial.location == "pypi.org"
        assert partial.caveats == ["who knows"]

    def test_absurd_length_varint_stops_the_read(self):
        """A length varint longer than any real one ends the read."""
        token = _token(
            _HEADER,
            # A caveat identifier whose length runs to a fourth varint byte.
            extra=bytes([BinarySerializer._IDENTIFIER, 0x80, 0x80, 0x80, 0x01]),
        )

        partial = services.deserialize_partial_macaroon(token)

        assert partial.identifier == "02ede3fe-dc00-45b9-9a13-9f16ad1c454d"
        assert partial.caveats == []

    def test_oversized_token_is_not_walked(self):
        """A paste past a few kilobytes is refused."""
        token = _token(_HEADER, extra=bytes(services._MAX_TOKEN_BYTES))

        assert services.deserialize_partial_macaroon(token) is None

    def test_a_second_identifier_does_not_speak_over_the_first(self):
        """Fields climb within a section, so the second identifier ends the read."""
        token = _token([*_HEADER[:2], (BinarySerializer._IDENTIFIER, b'[3,"forged"]')])

        partial = services.deserialize_partial_macaroon(token)

        assert partial.identifier == "02ede3fe-dc00-45b9-9a13-9f16ad1c454d"
        assert partial.caveats == []

    def test_identifier_that_is_not_utf8(self):
        """Hex would name a macaroon that the identifier itself cannot."""
        # These 16 bytes are not UTF-8, and their hex is a valid UUID.
        identifier = UUID("02ede3fe-dc00-45b9-9a13-9f16ad1c454d").bytes
        token = _token(
            [
                (BinarySerializer._LOCATION, b"pypi.org"),
                (BinarySerializer._IDENTIFIER, identifier),
                (BinarySerializer._EOS, None),
            ]
        )

        assert services.deserialize_partial_macaroon(token) is None

    @pytest.mark.parametrize(
        ("token", "reason"),
        [
            ("invalid", "no pypi- prefix"),
            ("pypi-A!!!", "body is not decodable base64"),
            ("pypi-AQEIcHlwaS5vcmc", "version 1, which we never issue"),
            ("pypi-Ag", "nothing after the version byte"),
            ("pypi-AgEIcHl\u2026", "a non-ASCII character, as when a UI elides"),
        ],
    )
    def test_nothing_readable(self, token, reason):
        assert services.deserialize_partial_macaroon(token) is None
