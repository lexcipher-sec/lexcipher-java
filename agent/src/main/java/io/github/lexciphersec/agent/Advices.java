package io.github.lexciphersec.agent;

import net.bytebuddy.asm.Advice;
import net.bytebuddy.implementation.bytecode.assign.Assigner;

/**
 * Advice inlined into hooked methods. Arguments are typed {@code Object} so that one advice
 * fits every overload and every copy of Bouncy Castle; the work is in {@link Hooks}.
 */
final class Advices {
    private Advices() {}

    static final class Service {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object svc) {
            Hooks.service(svc);
        }
    }

    static final class GetInstance {
        @Advice.OnMethodEnter
        static void enter(@Advice.Origin("#t") String type, @Advice.Argument(0) String alg) {
            Hooks.getInstance(type, alg);
        }
    }

    static final class SecurityProvidersChanged {
        @Advice.OnMethodExit
        static void exit() {
            Hooks.providersChanged();
        }
    }

    static final class SslContext {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(0) String protocol) {
            Hooks.sslContext(protocol);
        }
    }

    static final class TlsSuites {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, readOnly = false) String[] suites) {
            suites = Hooks.tlsSuites(suites);
        }
    }

    static final class TlsSocketHandshake {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object sock) {
            Hooks.tlsSocketHandshaked(sock);
        }
    }

    static final class TlsEngineHandshake {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object engine, @Advice.Return Object result) {
            Hooks.tlsEngineResult(engine, result);
        }
    }

    static final class CertPathValidate {
        @Advice.OnMethodExit
        static void exit(@Advice.Argument(0) Object path) {
            Hooks.certPathValidated(path);
        }
    }

    static final class CertPathBuild {
        @Advice.OnMethodExit
        static void exit(@Advice.Return Object result) {
            Hooks.certPathBuilt(result);
        }
    }

    static final class Spi {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object spi) {
            Hooks.spi(spi);
        }
    }

    static final class CipherInit {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object c, @Advice.Argument(0) int opmode, @Advice.Argument(1) Object key) {
            Hooks.cipherInit(c, opmode, key);
        }
    }

    static final class CipherInitNoParams {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object c, @Advice.Argument(1) Object key) {
            Hooks.cipherInitNoParams(c, key);
        }
    }

    static final class CipherInitParams {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object c, @Advice.Argument(2) Object params) {
            Hooks.cipherInitParams(c, params);
        }
    }

    static final class SignatureInitSign {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object s, @Advice.Argument(0) Object key) {
            Hooks.signatureInit(s, true, key);
        }
    }

    static final class SignatureInitVerify {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object s, @Advice.Argument(0) Object key) {
            Hooks.signatureInit(s, false, key);
        }
    }

    static final class SignatureSetParameter {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object s) {
            Hooks.signatureSetParameter(s);
        }
    }

    static final class SignatureUse {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object s) {
            Hooks.signatureUse(s);
        }
    }

    static final class MacInit {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object m, @Advice.Argument(0) Object key) {
            Hooks.macInit(m, key);
        }
    }

    static final class AgreementInit {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(0) Object key) {
            Hooks.agreementInit(key);
        }
    }

    static final class SecretKeyFactory {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object f, @Advice.Argument(0) Object spec) {
            Hooks.secretKeyFactory(f, spec);
        }
    }

    static final class KeyPairOut {
        @Advice.OnMethodExit
        static void exit(@Advice.Return Object kp) {
            Hooks.keyPair(kp);
        }
    }

    static final class UpgradeSize {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object g, @Advice.Argument(value = 0, readOnly = false) int bits) {
            bits = Hooks.upgradeSize(g, bits);
        }
    }

    static final class UpgradeSpec {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object spec) {
            spec = Hooks.upgradeSpec(spec);
        }
    }

    static final class BcConstraints {
        @Advice.OnMethodEnter
        static void enter(@Advice.Origin("#t") String registrar, @Advice.Argument(0) Object props) {
            Hooks.bcConstraints(registrar, props);
        }
    }

    static final class BcDigest {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object d) {
            Hooks.bcPrimitive(d, "digest", null);
        }
    }

    static final class BcCipherInit {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object c, @Advice.Argument(1) Object params) {
            Hooks.bcPrimitive(c, "cipher", params);
        }
    }

    static final class BcMacInit {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object m, @Advice.Argument(0) Object params) {
            Hooks.bcPrimitive(m, "mac", params);
        }
    }

    static final class BcHmacInit {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object m, @Advice.Argument(0) Object params) {
            Hooks.bcHmac(m, params);
        }
    }

    static final class BcPbe {
        @Advice.OnMethodEnter
        static void enter(@Advice.This Object g, @Advice.Argument(1) Object salt, @Advice.Argument(2) int iterations) {
            Hooks.bcPbe(g, salt, iterations);
        }
    }

    static final class BcKeyPair {
        @Advice.OnMethodExit
        static void exit(@Advice.This Object g, @Advice.Return Object pair) {
            Hooks.bcKeyPair(g, pair);
        }
    }

    static final class BcUpgrade {
        @Advice.OnMethodEnter
        static void enter(@Advice.Argument(value = 0, readOnly = false, typing = Assigner.Typing.DYNAMIC) Object params) {
            params = Hooks.bcUpgrade(params);
        }
    }

    static final class BcChaChaPoly {
        @Advice.OnMethodEnter
        static void enter() {
            Hooks.enterChaChaPoly();
        }

        @Advice.OnMethodExit(onThrowable = Throwable.class)
        static void exit() {
            Hooks.exitChaChaPoly();
        }
    }
}
