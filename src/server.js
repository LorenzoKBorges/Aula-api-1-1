import express from "express";
import cors from "cors";
import { prisma } from "./lib/prisma.ts"; 
import morgan from "morgan";
import argon2 from "argon2";
import jwt from "jsonwebtoken";
import { verificarToken } from "./middleware/authMiddleware.js";


const ACCESS_SECRET = process.env.ACCESS_TOKEN_SECRET || "chave_chupa_cabra_acesso";
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET || "chave_chupa_cabra_refresh";

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(cors());
app.use(morgan("dev"));

app.use((req, res, next) => {
    console.log(`\n------------------------------`);
    next();
});

// =========================================================================
// 🔓 ROTAS PÚBLICAS
// =========================================================================

// 📥 1. Registro de Usuários
app.post("/usuarios", async (req, res) => {
    console.log(`📥 [API] Recebendo dados para criar um novo usuário...`);
    try {
        const { email, senha, nome, bio, fotoUrl } = req.body;
        
        // 🛡️ Segurança: Gerando hash Argon2id antes de salvar no banco
        const senhaHash = await argon2.hash(senha, { type: argon2.argon2id });
        
        const novoUsuario = await prisma.usuario.create({
            data: {
                email,
                senha: senhaHash,
                nome,
                perfil: {
                    create: { bio, fotoUrl }
                }
            },
            include: { perfil: true }
        });
        
        console.log(`✅ [API] Usuário criado com sucesso! ID: ${novoUsuario.id}`);
        res.status(201).json(novoUsuario); 
    } catch (error) {
        console.error("❌ [API Erro] Erro completo do Prisma:", error.message || error);
        res.status(400).json({ erro: "Erro ao criar usuario", detalhe: error.message || error });
    }
});


app.post('/login', async (req, res) =>{
    const {email, senha} = req.body
    const usuario = await prisma.usuario.findUnique({
        where:{email}
    })

    if(!usuario){
        return res.json({error: "credenciais invalidas"})
    }

    const payload = {id: usuario.id, email: usuario.email}

    const accessToken = jwt.sign(payload, ACCESS_SECRET, {expiresIn: "15m"})
    const refreshToken = jwt.sign(payload, REFRESH_SECRET, {expiresIn: "30d"})

    await prisma.usuario.update({
        where: {id: usuario.id},
        data: {refreshToken: refreshToken}
    })


    return res.json({accessToken, refreshToken, usuario: {id: usuario.id, email: usuario.email}})
})




app.post("/refresh", async (req, res) =>{
    try{
        const {tokenRenovacao} = req.body

        if(!tokenRenovacao){
            return res.json({erro: "Refresh token não fornecido"})
        }

        const dadoVeridicados = jwt.verify(tokenRenovacao, REFRESH_SECRET)

        const usuario = await prisma.usuario.findUnique({
            where: {id: dadoVeridicados.id}
        })

        if(!usuario || usuario.refreshToken !== tokenRenovacao){
            return res.json({erro: "Refresh token invalido ou expirado"})
        }

        const novoPayload = {id: usuario.id, email: usuario.email}

        const novoAccesToken = jwt.sign(novoPayload, ACCESS_SECRET, {expiresIn: "15m"})

        return res.json({accessToken: novoAccesToken})
    }catch(error){
        return res.json({erro: "Token não gerado"})
    }
})






// =========================================================================
// 🔒 ROTAS PROTEGIDAS (Exigem Access Token válido no Header)
// =========================================================================

app.get("/usuarios", verificarToken, async (req, res) => {
    console.log(`🔍 [API] Buscando todos os usuários no banco de dados...`);
    try {
        console.log(`🔑 ID do Usuário requisitante: ${req.usuarioLogadoId}`);
        const usuarios = await prisma.usuario.findMany({ include: { perfil: true } });
        res.json(usuarios);
    } catch (error) {
        res.status(500).json({ error: "Erro ao buscar usuarios" });
    }
});

app.put("/usuarios/:id", verificarToken, async (req, res) => {
    const { id } = req.params;
    try {
        const { email, senha, bio, fotoUrl } = req.body;
        
        const senhaHash = senha ? await argon2.hash(senha, { type: argon2.argon2id }) : undefined;

        const usuarioAtualizado = await prisma.usuario.update({
            where: { id: Number(id) },
            data: {
                email,
                senha: senhaHash,
                perfil: {
                    upsert: {
                        create: { bio, fotoUrl },
                        update: { bio, fotoUrl }
                    }
                }
            },
            include: { perfil: true }
        });
        res.json(usuarioAtualizado);
    } catch (error) {
        res.status(400).json({ erro: "Erro ao atualizar usuario", detalhe: error.message });
    }
});

app.patch("/usuarios/:id", verificarToken, async (req, res) => {
    const { id } = req.params;
    try {
        const { email, senha, bio, fotoUrl } = req.body;
        const senhaHash = senha ? await argon2.hash(senha, { type: argon2.argon2id }) : undefined;

        const dadosAtualizacao = {
            email,
            senha: senhaHash,
            perfil: (bio || fotoUrl) ? { update: { bio, fotoUrl } } : undefined
        };

        Object.keys(dadosAtualizacao).forEach(key => dadosAtualizacao[key] === undefined && delete dadosAtualizacao[key]);

        const usuario = await prisma.usuario.update({
            where: { id: Number(id) },
            data: dadosAtualizacao,
            include: { perfil: true }
        });
        res.json(usuario);
    } catch (error) {
        res.status(400).json({ erro: "Erro ao atualizar parcialmente", detalhe: error.message });
    }
});

app.delete("/usuarios/:id", verificarToken, async (req, res) => {
    const { id } = req.params;
    try {
        await prisma.usuario.delete({ where: { id: Number(id) } });
        res.status(204).send();
    } catch (error) {
        res.status(400).json({ erro: "Erro ao deletar usuario", detalhe: error.message });
    }
});

app.listen(PORT, () => {
    console.log(`❌​1️⃣​8️⃣​ API para Maiores rodando em: http://localhost:${PORT}`);
});