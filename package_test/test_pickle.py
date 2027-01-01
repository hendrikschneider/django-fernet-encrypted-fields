import copy
import datetime
import pickle

from cryptography.fernet import InvalidToken
from django.core.cache import caches
from django.test import TestCase, override_settings

from encrypted_fields.fields import _PickledValue
from package_test.models import (
    PickleAbstractChild,
    PickleChild,
    PickleConcreteChild,
    PickleCustomState,
    PickleDictState,
    PickleParent,
    PickleProxy,
    PickleProxyChild,
    PickleRelated,
    TestModel,
)

SECRET = "my-secret-token"


def clear_keys(model):
    for field in model._meta.concrete_fields:
        field.__dict__.pop("keys", None)
        field.__dict__.pop("f", None)


class PickleTests(TestCase):
    def assert_encrypted(self, obj, *secrets):
        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            dumped = pickle.dumps(obj, protocol=protocol)
            for secret in secrets or (SECRET,):
                self.assertNotIn(secret.encode(), dumped)
        return pickle.loads(dumped)

    def test_saved_instance(self):
        pk = PickleParent.objects.create(secret=SECRET, plain="visible").pk
        obj = PickleParent.objects.get(pk=pk)

        self.assertIn(b"visible", pickle.dumps(obj))
        loaded = self.assert_encrypted(obj)

        self.assertEqual(loaded.secret, SECRET)
        self.assertEqual(obj.secret, SECRET)
        loaded.save()
        self.assertEqual(PickleParent.objects.get(pk=pk).secret, SECRET)

    def test_types_are_kept(self):
        values = {
            "char": "char",
            "text": "",
            "datetime": datetime.datetime(2026, 1, 2, 3, 4, 5, 6),
            "integer": 0,
            "date": datetime.date(2026, 1, 2),
            "floating": 1.5,
            "email": "a@example.com",
            "boolean": False,
        }
        loaded = pickle.loads(pickle.dumps(TestModel(**values)))
        for name, value in values.items():
            self.assertEqual(getattr(loaded, name), value)
            self.assertIs(type(getattr(loaded, name)), type(value))

    def test_json_keys_and_values(self):
        data = {"json-key": ["json-value", {"n": 1}]}
        loaded = self.assert_encrypted(PickleParent(data=data), "json-key", "json-value")
        self.assertEqual(loaded.data, data)

    def test_none_and_deferred(self):
        self.assertIsNone(pickle.loads(pickle.dumps(PickleParent())).secret)

        PickleParent.objects.create(secret=SECRET)
        loaded = self.assert_encrypted(PickleParent.objects.defer("secret").get())
        self.assertEqual(loaded.get_deferred_fields(), {"secret"})
        self.assertEqual(loaded.secret, SECRET)

    def test_inheritance(self):
        child = self.assert_encrypted(
            PickleChild(secret=SECRET, child_secret="other-secret"),
            SECRET,
            "other-secret",
        )
        self.assertEqual((child.secret, child.child_secret), (SECRET, "other-secret"))
        self.assertEqual(self.assert_encrypted(PickleProxy(secret=SECRET)).secret, SECRET)

    def test_related_instance_and_queryset(self):
        PickleRelated.objects.create(parent=PickleParent.objects.create(secret=SECRET))
        queryset = PickleRelated.objects.select_related("parent")
        loaded = self.assert_encrypted(queryset)
        with self.assertNumQueries(0):
            self.assertEqual(loaded[0].parent.secret, SECRET)

    def test_own_state_methods(self):
        loaded = self.assert_encrypted(PickleCustomState(secret=SECRET))
        self.assertEqual(loaded.custom, "kept")
        self.assertEqual(loaded.restored_secret, SECRET)

    def test_inherited_fields_with_own_state_methods(self):
        for model in (PickleAbstractChild, PickleConcreteChild, PickleProxyChild):
            with self.subTest(model=model.__name__):
                obj = model(secret=f" {SECRET} ")
                loaded = self.assert_encrypted(obj, SECRET, SECRET.upper())
                self.assertEqual(loaded.secret, SECRET.upper())
                self.assertEqual(copy.copy(obj).secret, SECRET.upper())
                self.assertEqual(copy.deepcopy(obj).secret, SECRET.upper())

    def test_state_methods_that_bypass_the_parent(self):
        obj = PickleDictState(secret=SECRET)
        self.assertEqual(self.assert_encrypted(obj).secret, SECRET)
        self.assertEqual(copy.copy(obj).secret, SECRET)

    def test_copy(self):
        obj = PickleParent(secret=SECRET, data={"a": [1]})
        shallow, deep = copy.copy(obj), copy.deepcopy(obj)
        self.assertEqual((shallow.secret, deep.secret), (SECRET, SECRET))
        self.assertIs(shallow.data, obj.data)
        self.assertEqual(deep.data, obj.data)
        self.assertIsNot(deep.data["a"], obj.data["a"])

    def test_pickle_from_earlier_version(self):
        obj = PickleParent(secret=SECRET)
        reconstruct, args, state = obj.__reduce__()
        state["secret"] = SECRET
        loaded = reconstruct(*args)
        loaded.__setstate__(state)
        self.assertEqual(loaded.secret, SECRET)

    def test_key_rotation(self):
        self.addCleanup(clear_keys, PickleParent)
        dumped = pickle.dumps(PickleParent(secret=SECRET))

        clear_keys(PickleParent)
        with override_settings(SALT_KEY=["new", "xyz"]):
            self.assertEqual(pickle.loads(dumped).secret, SECRET)

        clear_keys(PickleParent)
        with override_settings(SALT_KEY="new"), self.assertRaises(InvalidToken):
            pickle.loads(dumped)

    def test_undecryptable_value_is_loaded_from_the_database(self):
        self.addCleanup(clear_keys, PickleParent)
        pk = PickleParent.objects.create(secret=SECRET, plain="visible").pk
        obj = PickleParent.objects.get(pk=pk)

        # Written by a process that already has the new key, read by one that does not.
        clear_keys(PickleParent)
        with override_settings(SALT_KEY=["new", "xyz"]):
            dumped = pickle.dumps(obj)
        clear_keys(PickleParent)

        loaded = pickle.loads(dumped)
        self.assertEqual(loaded.get_deferred_fields(), {"secret"})
        self.assertEqual(loaded.plain, "visible")
        self.assertEqual(loaded.secret, SECRET)

    def test_field_that_is_no_longer_encrypted(self):
        obj = PickleParent.objects.create(plain="from the database")
        # A pickle from the time when ``plain`` was an encrypted field
        obj.plain = _PickledValue(PickleParent._meta.get_field("secret"), "from the pickle")

        loaded = pickle.loads(pickle.dumps(obj))
        self.assertEqual(loaded.get_deferred_fields(), {"plain"})
        self.assertEqual(loaded.plain, "from the database")

    def test_cache(self):
        cache = caches["default"]
        cache.set("obj", PickleParent(secret=SECRET))
        raw = cache._cache[cache.make_key("obj")]
        self.assertNotIn(SECRET.encode(), raw)
        self.assertEqual(cache.get("obj").secret, SECRET)
