from __future__ import annotations

import base64
import copy
import functools
import json
import pickle
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.backends.base.base import BaseDatabaseWrapper
from django.db.backends.base.operations import BaseDatabaseOperations
from django.db.models.expressions import Expression
from django.db.models.signals import class_prepared
from django.dispatch import receiver
from django.utils.functional import cached_property

_TypeAny = Any


class _PickledValue:
    """
    Stands in for a decrypted value in the state of a model instance.

    Only the ciphertext is written when the state is pickled. The value is
    encrypted at that moment, so ``copy.copy()`` and ``copy.deepcopy()``, which
    use the same state, do not pay for encryption.
    """

    def __init__(self, field: EncryptedFieldMixin, value: _TypeAny) -> None:
        self.field = field
        self.value = value

    def __deepcopy__(self, memo: dict[int, _TypeAny]) -> _PickledValue:
        return _PickledValue(self.field, copy.deepcopy(self.value, memo))

    def __reduce__(self) -> tuple[_TypeAny, ...]:
        # The value is pickled before it is encrypted to keep its exact type.
        token = self.field.f.encrypt(pickle.dumps(self.value, protocol=pickle.HIGHEST_PROTOCOL))
        return _PickledToken, (token,)


class _PickledToken:
    """The ciphertext of a value, as it comes out of a pickle."""

    def __init__(self, token: bytes) -> None:
        self.token = token


def _encrypt_state(instance: models.Model, state: dict[str, _TypeAny]) -> dict[str, _TypeAny]:
    state = state.copy()
    for field in instance._meta.concrete_fields:
        # A deferred field is missing in the state.
        value = state.get(field.attname)
        if (
            isinstance(field, EncryptedFieldMixin)
            and value is not None
            and not isinstance(value, _PickledValue)
        ):
            state[field.attname] = _PickledValue(field, value)
    return state


def _decrypt_state(instance: models.Model, state: dict[str, _TypeAny]) -> dict[str, _TypeAny]:
    fields = {field.attname: field for field in instance._meta.concrete_fields}
    is_saved = not getattr(state.get("_state"), "adding", True)
    decrypted = {}
    for name, value in state.items():
        if isinstance(value, _PickledValue):
            decrypted[name] = value.value
        elif isinstance(value, _PickledToken):
            field = fields.get(name)
            try:
                if not isinstance(field, EncryptedFieldMixin):
                    # The field was encrypted when the pickle was written.
                    raise InvalidToken
                # Fernet authenticates the token: only data written with one of our
                # own keys gets this far.
                decrypted[name] = pickle.loads(field.f.decrypt(value.token))  # noqa: S301
            except InvalidToken:
                # A field missing in the state is a deferred one: Django loads it
                # from the database on access. An unsaved instance has no such row.
                if not is_saved:
                    raise
        else:
            decrypted[name] = value
    return decrypted


def _encrypt_pickled_state(model: type[models.Model]) -> None:
    """
    Make instances of the model keep their encrypted fields encrypted in a pickle.

    Wraps the methods the model already has, so its own ``__getstate__()`` and
    ``__setstate__()`` keep working. A wrapper only acts on instances of exactly
    this model: for a subclass, the methods of its bases run inside the wrapper of
    the subclass and have to see the plain values, too.
    """
    if "_encrypts_pickled_state" in vars(model):
        return
    getstate = model.__getstate__
    setstate = model.__setstate__

    @functools.wraps(getstate)
    def __getstate__(self: models.Model) -> _TypeAny:  # noqa: N807
        state = getstate(self)
        if type(self) is model and isinstance(state, dict):
            state = _encrypt_state(self, state)
        return state

    @functools.wraps(setstate)
    def __setstate__(self: models.Model, state: _TypeAny) -> None:  # noqa: N807
        if type(self) is model and isinstance(state, dict):
            state = _decrypt_state(self, state)
        setstate(self, state)

    model.__getstate__ = __getstate__  # type: ignore[method-assign]
    model.__setstate__ = __setstate__  # type: ignore[method-assign]
    model._encrypts_pickled_state = True  # type: ignore[attr-defined]


@receiver(class_prepared)
def _encrypt_inherited_fields(sender: type[models.Model], **kwargs: _TypeAny) -> None:  # noqa: ARG001
    # contribute_to_class() is not called for the fields of a concrete parent, so
    # this covers proxy and multi-table children without an encrypted field of their own.
    if any(isinstance(field, EncryptedFieldMixin) for field in sender._meta.concrete_fields):
        _encrypt_pickled_state(sender)


class EncryptedFieldMixin:
    def contribute_to_class(self, cls: type[models.Model], name: str, **kwargs: _TypeAny) -> None:
        super().contribute_to_class(cls, name, **kwargs)
        _encrypt_pickled_state(cls)

    @cached_property
    def keys(self) -> list[bytes]:
        keys = []
        salt_keys = (
            settings.SALT_KEY if isinstance(settings.SALT_KEY, list) else [settings.SALT_KEY]
        )
        secret_keys = [settings.SECRET_KEY] + getattr(settings, "SECRET_KEY_FALLBACKS", list())
        for secret_key in secret_keys:
            for salt_key in salt_keys:
                salt = bytes(salt_key, "utf-8")
                kdf = PBKDF2HMAC(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=salt,
                    iterations=100_000,
                    backend=default_backend(),
                )
                keys.append(base64.urlsafe_b64encode(kdf.derive(secret_key.encode("utf-8"))))
        return keys

    @cached_property
    def f(self) -> Fernet | MultiFernet:
        if len(self.keys) == 1:
            return Fernet(self.keys[0])
        return MultiFernet([Fernet(k) for k in self.keys])

    def get_internal_type(self) -> str:
        """
        To treat everything as text
        """
        return "TextField"

    def get_prep_value(self, value: _TypeAny) -> _TypeAny:
        value = super().get_prep_value(value)
        if value:
            if not isinstance(value, str):
                value = str(value)
            return self.f.encrypt(bytes(value, "utf-8")).decode("utf-8")
        return None

    def get_db_prep_value(
        self,
        value: _TypeAny,
        connection: BaseDatabaseWrapper,  # noqa: ARG002
        prepared: bool = False,  # noqa: FBT001, FBT002
    ) -> _TypeAny:
        if not prepared:
            value = self.get_prep_value(value)
        return value

    def from_db_value(
        self,
        value: _TypeAny,
        expression: Expression,  # noqa: ARG002
        connection: BaseDatabaseWrapper,  # noqa: ARG002
    ) -> _TypeAny:
        return self.to_python(value)

    def to_python(self, value: _TypeAny) -> _TypeAny:
        if value is None or not isinstance(value, str) or hasattr(self, "_already_decrypted"):
            return value
        try:
            value = self.f.decrypt(bytes(value, "utf-8")).decode("utf-8")
        except InvalidToken:
            pass
        except UnicodeEncodeError:
            pass
        return super().to_python(value)

    def clean(self, value: _TypeAny, model_instance: models.Field) -> _TypeAny:
        """
        Create and assign a semaphore so that to_python method will not try
        to decrypt an already decrypted value during cleaning of a form
        """
        self._already_decrypted = True
        ret = super().clean(value, model_instance)
        del self._already_decrypted
        return ret


class EncryptedCharField(EncryptedFieldMixin, models.CharField):
    pass


class EncryptedTextField(EncryptedFieldMixin, models.TextField):
    pass


class EncryptedDateTimeField(EncryptedFieldMixin, models.DateTimeField):
    pass


class EncryptedIntegerField(EncryptedFieldMixin, models.IntegerField):
    @cached_property
    def validators(self) -> list[MinValueValidator | MaxValueValidator]:
        # These validators can't be added at field initialization time since
        # they're based on values retrieved from `connection`.
        validators_ = [*self.default_validators, *self._validators]
        internal_type = models.IntegerField().get_internal_type()
        min_value, max_value = BaseDatabaseOperations.integer_field_ranges[internal_type]
        if min_value is not None and not any(
            (
                isinstance(validator, MinValueValidator)
                and (
                    validator.limit_value()
                    if callable(validator.limit_value)
                    else validator.limit_value
                )
                >= min_value
            )
            for validator in validators_
        ):
            validators_.append(MinValueValidator(min_value))
        if max_value is not None and not any(
            (
                isinstance(validator, MaxValueValidator)
                and (
                    validator.limit_value()
                    if callable(validator.limit_value)
                    else validator.limit_value
                )
                <= max_value
            )
            for validator in validators_
        ):
            validators_.append(MaxValueValidator(max_value))
        return validators_


class EncryptedDateField(EncryptedFieldMixin, models.DateField):
    pass


class EncryptedFloatField(EncryptedFieldMixin, models.FloatField):
    pass


class EncryptedEmailField(EncryptedFieldMixin, models.EmailField):
    pass


class EncryptedBooleanField(EncryptedFieldMixin, models.BooleanField):
    pass


class EncryptedJSONField(EncryptedFieldMixin, models.JSONField):
    def _encrypt_values(self, value: _TypeAny) -> _TypeAny:
        if isinstance(value, dict):
            return {key: self._encrypt_values(data) for key, data in value.items()}
        if isinstance(value, list):
            return [self._encrypt_values(data) for data in value]
        value = str(value)
        return self.f.encrypt(bytes(value, "utf-8")).decode("utf-8")

    def _decrypt_values(self, value: _TypeAny) -> _TypeAny:
        if value is None:
            return value
        if isinstance(value, dict):
            return {key: self._decrypt_values(data) for key, data in value.items()}
        if isinstance(value, list):
            return [self._decrypt_values(data) for data in value]
        value = str(value)
        return self.f.decrypt(bytes(value, "utf-8")).decode("utf-8")

    def get_prep_value(self, value: _TypeAny) -> str:
        return json.dumps(self._encrypt_values(value=value), cls=self.encoder)

    def get_internal_type(self) -> str:
        return "JSONField"

    def to_python(self, value: _TypeAny) -> _TypeAny:
        if value is None or not isinstance(value, str) or hasattr(self, "_already_decrypted"):
            return value
        try:
            value = self._decrypt_values(value=json.loads(value))
        except InvalidToken:
            pass
        except UnicodeEncodeError:
            pass
        return super().to_python(value)
