package com.cofre.security;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * Buffer mutável para dados sensíveis (senhas e Recovery Keys) na JVM.
 *
 * <p>Limita a criação e retenção de {@link String}s imutáveis e zera explicitamente
 * os arrays internos com {@code Arrays.fill} ao chamar {@link #close()} ou {@link #wipe()}.
 *
 * <p><strong>Limitação conhecida da plataforma JVM/JavaFX:</strong> Controles como
 * {@code javafx.scene.control.PasswordField} podem criar {@link String}s temporárias
 * internamente antes da cópia para este buffer; a coleta e sobrescrita imediata dessas
 * {@link String}s temporárias não é garantida pela JVM. Este buffer garante apenas
 * minimizar cópias adicionais e limpar imediatamente os dados sob controle da camada de serviço.
 */
public final class SecretBuffer implements AutoCloseable {

    private char[] chars;
    private boolean wiped;

    private SecretBuffer(char[] chars) {
        this.chars = chars;
        this.wiped = false;
    }

    /**
     * Cria um {@link SecretBuffer} copiando defensivamente o array fornecido.
     */
    public static SecretBuffer fromChars(char[] source) {
        if (source == null) {
            throw new IllegalArgumentException("Buffer de origem não pode ser nulo");
        }
        return new SecretBuffer(Arrays.copyOf(source, source.length));
    }

    /**
     * Cria um {@link SecretBuffer} a partir de uma {@link CharSequence} (ex.: {@code PasswordField.getCharacters()})
     * sem exigir conversão intermediária para {@link String}.
     */
    public static SecretBuffer fromCharSequence(CharSequence sequence) {
        if (sequence == null) {
            throw new IllegalArgumentException("Sequência de origem não pode ser nula");
        }
        char[] copy = new char[sequence.length()];
        for (int i = 0; i < sequence.length(); i++) {
            copy[i] = sequence.charAt(i);
        }
        return new SecretBuffer(copy);
    }

    /**
     * Cria um {@link SecretBuffer} decodificando bytes UTF-8 (zerando o buffer temporário se solicitado).
     */
    public static SecretBuffer fromUtf8Bytes(byte[] utf8Bytes) {
        if (utf8Bytes == null) {
            throw new IllegalArgumentException("Bytes UTF-8 não podem ser nulos");
        }
        CharBuffer cb = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(utf8Bytes));
        char[] copy = new char[cb.remaining()];
        cb.get(copy);
        if (cb.hasArray()) {
            Arrays.fill(cb.array(), '\0');
        }
        return new SecretBuffer(copy);
    }

    public int length() {
        ensureNotWiped();
        return chars.length;
    }

    public boolean isEmpty() {
        ensureNotWiped();
        return chars.length == 0;
    }

    public boolean isWiped() {
        return wiped;
    }

    /**
     * Retorna cópia dos caracteres internos; o chamador é responsável por zerar o array retornado.
     */
    public char[] copyChars() {
        ensureNotWiped();
        return Arrays.copyOf(chars, chars.length);
    }

    /**
     * Codifica o conteúdo em UTF-8 e depois em Base64 (bytes ASCII), zerando o buffer UTF-8 intermediário.
     * O chamador deve zerar o array {@code byte[]} retornado após enviá-lo ao pipe IPC.
     */
    public byte[] toBase64Bytes() {
        ensureNotWiped();
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] utf8 = new byte[bb.remaining()];
        bb.get(utf8);
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), (byte) 0);
        }
        try {
            return Base64.getEncoder().encode(utf8);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    /**
     * Zera explicitamente o conteúdo sensível em memória.
     */
    public void wipe() {
        if (!wiped && chars != null) {
            Arrays.fill(chars, '\0');
            chars = null;
            wiped = true;
        }
    }

    @Override
    public void close() {
        wipe();
    }

    private void ensureNotWiped() {
        if (wiped || chars == null) {
            throw new IllegalStateException("SecretBuffer já foi limpo");
        }
    }

    @Override
    public String toString() {
        return "[SECRET_BUFFER]";
    }
}
