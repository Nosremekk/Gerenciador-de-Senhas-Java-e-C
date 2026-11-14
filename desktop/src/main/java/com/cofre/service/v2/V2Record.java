package com.cofre.service.v2;

import com.cofre.security.SecretBuffer;

/**
 * Registro retornado pelo backend V2 em {@code LIST_V2}, mantendo a senha em {@link SecretBuffer}
 * mutável que pode ser limpo explicitamente após exibição/uso.
 */
public final class V2Record implements AutoCloseable {

    private final int id;
    private final String servico;
    private final String usuario;
    private final SecretBuffer senha;

    public V2Record(int id, String servico, String usuario, SecretBuffer senha) {
        this.id = id;
        this.servico = servico;
        this.usuario = usuario;
        this.senha = senha;
    }

    public int getId() {
        return id;
    }

    public String getServico() {
        return servico;
    }

    public String getUsuario() {
        return usuario;
    }

    public SecretBuffer getSenha() {
        return senha;
    }

    @Override
    public void close() {
        if (senha != null) {
            senha.close();
        }
    }
}
