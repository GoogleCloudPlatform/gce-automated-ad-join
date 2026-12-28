#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
#

import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import ldap3

import main
from ad.domain import ActiveDirectoryConnection, LdapException


class ConfigurationTests(unittest.TestCase):
    def test_default_and_simple_authentication_are_forwarded(self):
        cases = [
            ({}, False, "ntlm"),
            ({"LDAP_BIND_AUTHENTICATION": "SiMpLe", "USE_LDAPS": "TRUE"}, True, "simple"),
        ]
        for settings, use_ldaps, method in cases:
            with self.subTest(method=method), mock.patch.dict(os.environ, {
                "AD_DOMAIN": "example.com",
                "AD_DOMAINCONTROLLER": "dc.example.com",
                "AD_USERNAME": "EXAMPLE\\user",
                "AD_PASSWORD": "password",
                **settings,
            }, clear=True), mock.patch.object(main, "__read_certificate_data", return_value="CA"), \
                    mock.patch.object(ActiveDirectoryConnection, "connect") as connect:
                getattr(main, "__connect_to_activedirectory")()
                connect.assert_called_once_with(
                    "dc.example.com", "DC=example,DC=com", "EXAMPLE\\user",
                    "password", use_ldaps, "CA" if use_ldaps else None, method)

    def test_invalid_or_insecure_configuration_fails_before_network_or_secret_reads(self):
        for settings in [
            {"LDAP_BIND_AUTHENTICATION": "simple"},
            {"LDAP_BIND_AUTHENTICATION": "simple", "USE_LDAPS": "yes"},
            {"LDAP_BIND_AUTHENTICATION": ""},
            {"LDAP_BIND_AUTHENTICATION": "unknown", "USE_LDAPS": "true"},
        ]:
            with self.subTest(settings=settings), mock.patch.dict(os.environ, {
                "AD_DOMAIN": "example.com", **settings,
            }, clear=True), mock.patch.object(ActiveDirectoryConnection, "locate_domain_controllers") as lookup, \
                    mock.patch.object(main, "__read_ad_password") as password:
                with self.assertRaises(main.ConfigurationException):
                    getattr(main, "__connect_to_activedirectory")()
                lookup.assert_not_called()
                password.assert_not_called()


class BindTests(unittest.TestCase):
    def test_ntlm_remains_default_with_and_without_ldaps(self):
        for use_ldaps in (False, True):
            with self.subTest(use_ldaps=use_ldaps), \
                    mock.patch("ad.domain.ldap3.Server") as server, \
                    mock.patch("ad.domain.ldap3.Connection") as connection, \
                    mock.patch("ad.domain.ActiveDirectoryConnection") as result:
                result.connect = ActiveDirectoryConnection.connect
                result.connect("dc.example.com", "DC=example,DC=com", "EXAMPLE\\user",
                               "password", use_ldaps)
                self.assertEqual(connection.call_args.kwargs["authentication"], ldap3.NTLM)
                self.assertTrue(connection.call_args.kwargs["auto_referrals"])
                self.assertEqual(server.call_args.kwargs["use_ssl"], use_ldaps)
                if use_ldaps:
                    self.assertEqual(server.call_args.kwargs["tls"].validate, ssl.CERT_REQUIRED)

    def test_simple_bind_disables_referrals_and_requires_certificate_verification(self):
        with mock.patch("ad.domain.ldap3.Server") as server, \
                mock.patch("ad.domain.ldap3.Connection") as connection, \
                mock.patch("ad.domain.ActiveDirectoryConnection"):
            ActiveDirectoryConnection.connect(
                "dc.example.com", "DC=example,DC=com", "user@example.com", "password",
                True, "CA", "simple")
            self.assertEqual(connection.call_args.kwargs["authentication"], ldap3.SIMPLE)
            self.assertFalse(connection.call_args.kwargs["auto_referrals"])
            self.assertEqual(server.call_args.kwargs["tls"].validate, ssl.CERT_REQUIRED)
            self.assertEqual(server.call_args.kwargs["tls"].ca_certs_data, "CA")

    def test_invalid_simple_bind_never_constructs_a_connection(self):
        for method, use_ldaps, user, password in [
            ("simple", False, "user", "password"),
            ("simple", True, "", "password"),
            ("simple", True, "user", ""),
            ("invalid", True, "user", "password"),
        ]:
            with self.subTest(method=method, use_ldaps=use_ldaps, user=user, password=password), \
                    mock.patch("ad.domain.ldap3.Server") as server, \
                    mock.patch("ad.domain.ldap3.Connection") as connection:
                with self.assertRaises(LdapException):
                    ActiveDirectoryConnection.connect(
                        "dc.example.com", "DC=example,DC=com", user, password,
                        use_ldaps, authentication_method=method)
                server.assert_not_called()
                connection.assert_not_called()


class UserUpnTests(unittest.TestCase):
    def test_username_formats_resolve_to_directory_upn(self):
        cases = [
            ("EXAMPLE\\user", "DC=example,DC=com", ldap3.SUBTREE,
             "(&(objectClass=user)(sAMAccountName=user))"),
            ("user@example.com", "DC=example,DC=com", ldap3.SUBTREE,
             "(&(objectClass=user)(userPrincipalName=user@example.com))"),
            ("CN=Test\\, User,DC=example,DC=com", "CN=Test\\, User,DC=example,DC=com",
             ldap3.BASE, "(objectClass=user)"),
            ("EXAMPLE\\user*)(x=*", "DC=example,DC=com", ldap3.SUBTREE,
             r"(&(objectClass=user)(sAMAccountName=user\2a\29\28x=\2a))"),
        ]
        for user, base, scope, search_filter in cases:
            with self.subTest(user=user):
                connection = mock.create_autospec(ldap3.Connection, instance=True)
                connection.entries = [{"userPrincipalName": "user@example.com"}]
                ad = ActiveDirectoryConnection("dc.example.com", connection, "DC=example,DC=com")
                self.assertEqual(ad.get_user_upn(user), "user@example.com")
                connection.search.assert_called_once_with(
                    search_filter=search_filter, search_base=base, search_scope=scope,
                    attributes=["userPrincipalName"])


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to generate a test certificate")
class VerifiedLdapsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.key = os.path.join(cls.tempdir.name, "key.pem")
        cls.cert = os.path.join(cls.tempdir.name, "cert.pem")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cls.key, "-out", cls.cert, "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(cls.cert, encoding="ascii") as cert:
            cls.certificate = cert.read()

    @classmethod
    def tearDownClass(cls):
        cls.tempdir.cleanup()

    def test_simple_bind_requires_trusted_matching_certificate(self):
        cases = [
            ("localhost", self.certificate, True),
            ("localhost", None, False),
            ("127.0.0.1", self.certificate, False),
        ]
        for hostname, certificate, succeeds in cases:
            with self.subTest(hostname=hostname, trusted=certificate is not None):
                self.check_bind(hostname, certificate, succeeds)

    def check_bind(self, hostname, certificate, succeeds):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        received = []

        def serve():
            try:
                client, _ = listener.accept()
                with client:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(self.cert, self.key)
                    with context.wrap_socket(client, server_side=True) as tls:
                        tls.settimeout(5)
                        received.append(tls.recv(4096))
                        if received[-1]:
                            tls.sendall(bytes.fromhex("300c02010161070a010004000400"))
            except (OSError, ssl.SSLError):
                pass
            finally:
                listener.close()

        thread = threading.Thread(target=serve)
        thread.start()
        original_server = ldap3.Server

        def server_with_test_port(host, **kwargs):
            kwargs["port"] = port
            kwargs["get_info"] = ldap3.NONE
            kwargs["mode"] = ldap3.IP_V4_ONLY
            return original_server(host, **kwargs)

        try:
            with mock.patch("ad.domain.ldap3.Server", side_effect=server_with_test_port):
                if succeeds:
                    connection = ActiveDirectoryConnection.connect(
                        hostname, "DC=example,DC=com", "user@example.com", "secret",
                        True, certificate, "simple")
                    self.assertEqual(connection.get_user(), "user@example.com")
                    connection._ActiveDirectoryConnection__connection.unbind()
                else:
                    with self.assertRaises(LdapException):
                        ActiveDirectoryConnection.connect(
                            hostname, "DC=example,DC=com", "user@example.com", "secret",
                            True, certificate, "simple")
        finally:
            thread.join(timeout=7)
        self.assertFalse(thread.is_alive())
        self.assertEqual(any(b"secret" in data for data in received), succeeds)


if __name__ == "__main__":
    unittest.main()
