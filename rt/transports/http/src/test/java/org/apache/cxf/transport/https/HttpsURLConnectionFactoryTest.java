/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.cxf.transport.https;

import java.lang.reflect.Field;
import java.net.HttpURLConnection;
import java.net.URL;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;

import org.apache.cxf.common.util.ReflectionUtil;
import org.apache.cxf.configuration.jsse.SSLUtils;
import org.apache.cxf.configuration.jsse.TLSClientParameters;
import org.easymock.EasyMock;
import org.junit.Assert;
import org.junit.Test;

public class HttpsURLConnectionFactoryTest {

    @Test
    public void noExplicitKeystoreNoCertAlias() throws Exception {
        clearDefaults();
        System.clearProperty("javax.net.ssl.keyStore");
        System.clearProperty("javax.net.ssl.keyStorePassword");

        HttpsURLConnectionFactory factory = new HttpsURLConnectionFactory();
        Assert.assertNull(factory.socketFactory);

        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(false);

        HttpsURLConnection conn = EasyMock.createMock(HttpsURLConnection.class);

        try {
            factory.decorateWithTLS(tlsClientParams, conn);
        } catch (NullPointerException e) {
            Assert.fail("should not fail with NullPointerException");
        }
    }

    @Test
    public void noExplicitKeystoreWithCertAlias() throws Exception {
        clearDefaults();
        System.clearProperty("javax.net.ssl.keyStore");
        System.clearProperty("javax.net.ssl.keyStorePassword");

        HttpsURLConnectionFactory factory = new HttpsURLConnectionFactory();
        Assert.assertNull(factory.socketFactory);

        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(false);
        tlsClientParams.setCertAlias("someAlias");

        HttpsURLConnection conn = EasyMock.createMock(HttpsURLConnection.class);

        try {
            factory.decorateWithTLS(tlsClientParams, conn);
        } catch (NullPointerException e) {
            Assert.fail("should not fail with NullPointerException");
        }
    }

    @Test
    public void defaultKeystoreNoCertAlias() throws Exception {
        clearDefaults();
        String keystorePath = getClass().getResource("resources/defaultkeystore2").getPath();
        System.setProperty("javax.net.ssl.keyStore", keystorePath);
        System.setProperty("javax.net.ssl.keyStorePassword", "123456");

        HttpsURLConnectionFactory factory = new HttpsURLConnectionFactory();
        Assert.assertNull(factory.socketFactory);

        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(false);

        HttpsURLConnection conn = EasyMock.createMock(HttpsURLConnection.class);

        try {
            factory.decorateWithTLS(tlsClientParams, conn);
        } catch (NullPointerException e) {
            Assert.fail("should not fail with NullPointerException");
        }
    }

    @Test
    public void defaultKeystoreWithCertAlias() throws Exception {
        clearDefaults();
        String keystorePath = getClass().getResource("resources/defaultkeystore2").getPath();
        System.setProperty("javax.net.ssl.keyStore", keystorePath);
        System.setProperty("javax.net.ssl.keyStorePassword", "123456");

        HttpsURLConnectionFactory factory = new HttpsURLConnectionFactory();
        Assert.assertNull(factory.socketFactory);

        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(false);
        tlsClientParams.setCertAlias("someAlias");

        HttpsURLConnection conn = EasyMock.createMock(HttpsURLConnection.class);

        try {
            factory.decorateWithTLS(tlsClientParams, conn);
        } catch (NullPointerException e) {
            Assert.fail("should not fail with NullPointerException");
        }
    }

    // CVE-2018-8039: with java.protocol.handler.pkgs=com.sun.net.ssl.internal.www.protocol the
    // connection is not a javax HttpsURLConnection, and the hostname verifier is installed through a
    // proxy of the deprecated verify(String urlHostname, String certHostname) interface.
    @Test
    public void deprecatedHostnameVerifierRejectsMismatchingHost() throws Exception {
        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(true);

        LegacyHostnameVerifier verifier = decorateLegacyConnection(tlsClientParams);

        Assert.assertFalse("hostname verification must not be bypassed",
                           verifier.verify("localhost", "Bethal"));
        Assert.assertFalse("hostname verification must not be bypassed",
                           verifier.verify("www.apache.org", "www.attacker.com"));
        Assert.assertTrue(verifier.verify("localhost", "localhost"));
        Assert.assertTrue(verifier.verify("www.apache.org", "*.apache.org"));
    }

    @Test
    public void deprecatedHostnameVerifierFailsClosed() throws Exception {
        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(true);
        // a javax verifier with no verify(String, String) method: the deprecated call cannot be
        // delegated, so it must be rejected rather than accepted
        tlsClientParams.setHostnameVerifier(new HostnameVerifier() {
            @Override
            public boolean verify(String host, SSLSession session) {
                return true;
            }
        });

        LegacyHostnameVerifier verifier = decorateLegacyConnection(tlsClientParams);

        Assert.assertFalse(verifier.verify("localhost", "Bethal"));
        Assert.assertFalse(verifier.verify("localhost", "localhost"));
    }

    @Test
    public void deprecatedHostnameVerifierDisableCNCheck() throws Exception {
        TLSClientParameters tlsClientParams = new TLSClientParameters();
        tlsClientParams.setUseHttpsURLConnectionDefaultSslSocketFactory(true);
        tlsClientParams.setDisableCNCheck(true);

        LegacyHostnameVerifier verifier = decorateLegacyConnection(tlsClientParams);

        Assert.assertTrue(verifier.verify("localhost", "Bethal"));
        Assert.assertFalse(verifier.verify("localhost", ""));
    }

    private LegacyHostnameVerifier decorateLegacyConnection(TLSClientParameters tlsClientParams)
        throws Exception {
        HttpsURLConnectionFactory factory = new HttpsURLConnectionFactory();
        LegacyHttpsURLConnection conn =
            new LegacyHttpsURLConnection(new URL("https://localhost:9001/SoapContext/HttpsPort"));

        factory.decorateWithTLS(tlsClientParams, conn);

        Assert.assertNotNull("the deprecated hostname verifier was not installed",
                             conn.getHostnameVerifier());
        Assert.assertNotNull(conn.getSSLSocketFactory());
        return conn.getHostnameVerifier();
    }

    private void clearDefaults() throws IllegalAccessException {
        Field defaultManagers = ReflectionUtil.getDeclaredField(SSLUtils.class, "defaultManagers");
        ReflectionUtil.setAccessible(defaultManagers);

        defaultManagers.set(SSLUtils.class, null);
    }

    /**
     * Mirrors the deprecated com.sun.net.ssl.HostnameVerifier.
     */
    public interface LegacyHostnameVerifier {
        boolean verify(String urlHostname, String certHostname);
    }

    /**
     * Mirrors the deprecated com.sun.net.ssl HttpsURLConnection, which is not a
     * javax.net.ssl.HttpsURLConnection.
     */
    public static class LegacyHttpsURLConnection extends HttpURLConnection {
        private LegacyHostnameVerifier hostnameVerifier;
        private SSLSocketFactory sslSocketFactory;

        public LegacyHttpsURLConnection(URL url) {
            super(url);
        }

        public LegacyHostnameVerifier getHostnameVerifier() {
            return hostnameVerifier;
        }

        public void setHostnameVerifier(LegacyHostnameVerifier verifier) {
            this.hostnameVerifier = verifier;
        }

        public SSLSocketFactory getSSLSocketFactory() {
            return sslSocketFactory;
        }

        public void setSSLSocketFactory(SSLSocketFactory factory) {
            this.sslSocketFactory = factory;
        }

        @Override
        public void disconnect() {
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public void connect() {
        }
    }

}
