package com.cofre.ui.v2;

import com.cofre.security.SecretBuffer;

import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Validação sintática local de frases de recuperação BIP-39 (24 palavras)
 * antes do envio ao backend C, sem registrar palavras em logs.
 */
public final class Bip39InputValidator {

    public static final int EXPECTED_WORD_COUNT = 24;
    private static final Pattern ASCII_LOWER_WORD = Pattern.compile("^[a-z]{2,12}$");

    private Bip39InputValidator() {
    }

    public record ValidationResult(boolean valid, String errorMessage) {
    }

    public static ValidationResult validate(CharSequence rawInput) {
        if (rawInput == null) {
            return new ValidationResult(false, "Informe as 24 palavras da Recovery Key.");
        }
        String trimmed = rawInput.toString().trim();
        if (trimmed.isEmpty()) {
            return new ValidationResult(false, "Informe as 24 palavras da Recovery Key.");
        }
        String[] words = trimmed.split("\\s+");
        if (words.length != EXPECTED_WORD_COUNT) {
            return new ValidationResult(false,
                    "A Recovery Key deve conter exatamente 24 palavras (informadas: " + words.length + ").");
        }
        for (int i = 0; i < words.length; i++) {
            String normalized = words[i].toLowerCase();
            if (!ASCII_LOWER_WORD.matcher(normalized).matches()) {
                return new ValidationResult(false,
                        "Palavra #" + (i + 1) + " possui formato inválido. Use apenas letras a-z.");
            }
        }
        return new ValidationResult(true, null);
    }

    /**
     * Normaliza espaços entre palavras e constrói um {@link SecretBuffer}
     * sem reter logs da frase.
     */
    public static SecretBuffer toNormalizedBuffer(CharSequence rawInput) {
        String[] words = rawInput.toString().trim().toLowerCase().split("\\s+");
        String normalized = String.join(" ", words);
        char[] chars = normalized.toCharArray();
        try {
            return SecretBuffer.fromChars(chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }
}
