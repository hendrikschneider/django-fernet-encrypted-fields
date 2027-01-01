from django.db import models

from encrypted_fields.fields import (
    EncryptedBooleanField,
    EncryptedCharField,
    EncryptedDateField,
    EncryptedDateTimeField,
    EncryptedEmailField,
    EncryptedFloatField,
    EncryptedIntegerField,
    EncryptedJSONField,
    EncryptedTextField,
)


class TestModel(models.Model):
    char = EncryptedCharField(max_length=255, null=True, blank=True)
    text = EncryptedTextField(null=True, blank=True)
    datetime = EncryptedDateTimeField(null=True, blank=True)
    integer = EncryptedIntegerField(null=True, blank=True)
    date = EncryptedDateField(null=True, blank=True)
    floating = EncryptedFloatField(null=True, blank=True)
    email = EncryptedEmailField(null=True, blank=True)
    boolean = EncryptedBooleanField(default=False, null=True)
    json = EncryptedJSONField(default=dict, null=True, blank=True)


class PickleBase(models.Model):
    secret = EncryptedTextField(null=True)
    data = EncryptedJSONField(null=True)

    class Meta:
        abstract = True


class PickleParent(PickleBase):
    plain = models.TextField(default="")


class PickleChild(PickleParent):
    child_secret = EncryptedTextField(null=True)


class PickleProxy(PickleParent):
    class Meta:
        proxy = True


class PickleRelated(models.Model):
    parent = models.ForeignKey(PickleParent, on_delete=models.CASCADE)


class PickleCustomState(models.Model):
    secret = EncryptedTextField(null=True)

    def __getstate__(self):
        return {**super().__getstate__(), "custom": "kept"}

    def __setstate__(self, state):
        super().__setstate__(state)
        self.restored_secret = self.secret


class StripSecretMixin:
    """State methods that work on the plain value they get from ``super()``."""

    def __getstate__(self):
        state = super().__getstate__()
        state["secret"] = state["secret"].strip()
        return state

    def __setstate__(self, state):
        super().__setstate__({**state, "secret": state["secret"].upper()})


class PickleAbstractChild(StripSecretMixin, PickleBase):
    pass


class PickleConcreteChild(StripSecretMixin, PickleParent):
    pass


class PickleProxyChild(StripSecretMixin, PickleParent):
    class Meta:
        proxy = True


class PickleDictState(PickleParent):
    """State methods that bypass those of the parent."""

    def __getstate__(self):
        return self.__dict__.copy()

    def __setstate__(self, state):
        self.__dict__.update(state)
