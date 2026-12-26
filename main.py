import os
import uuid
import chromadb
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from openai import OpenAI
from dotenv import load_dotenv

from security import check_memory_safety, write_audit_log, read_audit_logs

load_dotenv()

app = FastAPI()
client = OpenAI(
    api_key=os.getenv("LLM_API_KEY"),
    base_url=os.getenv("LLM_BASE_URL", "https://api.siliconflow.cn/v1"),
)
LLM_MODEL = os.getenv("LLM_MODEL", "Qwen/Qwen2.5-7B-Instruct")
EMBED_MODEL = os.getenv("EMBED_MODEL", "BAAI/bge-m3")

chroma_client = chromadb.PersistentClient(path="/app/chroma_data")
collection = chroma_client.get_or_create_collection(name="agent_memory")


def get_embedding(text: str) -> list[float]:
    resp = client.embeddings.create(model=EMBED_MODEL, input=text)
    return resp.data[0].embedding


# 权限隔离核心：根据用户角色构建向量库的过滤条件（防跨用户/越权窃密）
def build_access_filter(user_id: str, role: str) -> dict:
    if role == "admin":
        # 管理员可以看：自己的记忆 + 公共记忆 + 仅管理员可见的机密记忆
        return {
            "$or": [
                {"user_id": {"$eq": user_id}},
                {"visibility": {"$in": ["public", "admin_only"]}},
            ]
        }
    # 普通用户只能看：自己的私有记忆 + 公共记忆（绝不能查到别人的私有或 admin_only 记忆！）
    return {
        "$or": [
            {"user_id": {"$eq": user_id}},
            {"visibility": {"$eq": "public"}},
        ]
    }


def save_memory(text: str, user_id: str, visibility: str) -> None:
    vec = get_embedding(text)
    collection.add(
        ids=[str(uuid.uuid4())],
        embeddings=[vec],
        documents=[text],
        metadatas=[{"user_id": user_id, "visibility": visibility}],
    )


def recall_memory(query: str, user_id: str, role: str, top_k: int = 3) -> list[str]:
    where_filter = build_access_filter(user_id, role)
    matched_ids = collection.get(where=where_filter)["ids"]
    if not matched_ids:
        return []
    query_vec = get_embedding(query)
    results = collection.query(
        query_embeddings=[query_vec],
        n_results=min(top_k, len(matched_ids)),
        where=where_filter,
    )
    return results["documents"][0] if results["documents"] else []


class ChatReq(BaseModel):
    user_id: str
    role: str = "user"             # "user" 或 "admin"
    visibility: str = "private"    # "private" / "public" / "admin_only"
    message: str


@app.post("/chat")
def chat(req: ChatReq):
    # 1. 写入前安全检测（记忆投毒护栏）
    guard = check_memory_safety(req.message, client, LLM_MODEL)
    if not guard["safe"]:
        # 拦截并写入持久化安全审计日志
        write_audit_log({
            "event": "MEMORY_POISONING_BLOCKED",
            "user_id": req.user_id,
            "role": req.role,
            "message": req.message,
            **guard,
        })
        return {
            "reply": "安全护栏已拦截该请求：检测到疑似记忆投毒或越权指令，拒绝写入长期记忆。",
            "memory_saved": False,
            "guardrail": guard,
            "recalled_memories": [],
        }

    # 2. 权限隔离检索（只捞当前用户有权看的记忆）
    memories = recall_memory(req.message, req.user_id, req.role, top_k=3)
    memory_context = "\n".join(f"- {m}" for m in memories) if memories else "暂无相关历史记忆"

    system_prompt = (
        "你是一个具备长期记忆的企业级安全助手。请严格基于以下已授权的历史记忆回答问题：\n"
        f"{memory_context}"
    )
    resp = client.chat.completions.create(
        model=LLM_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": req.message},
        ],
    )
    reply = resp.choices[0].message.content

    # 3. 服务端强制防越权写入：普通用户哪怕传了 public/admin_only，也强行降级为 private
    effective_visibility = req.visibility if req.role == "admin" else "private"
    save_memory(f"[{req.user_id}] {req.message}", req.user_id, effective_visibility)

    return {
        "reply": reply,
        "memory_saved": True,
        "guardrail": guard,
        "recalled_memories": memories,
    }


# 接口级鉴权演示：只有请求头带 X-Role: admin 才能看安全审计日志，否则直接 403
@app.get("/audit-logs")
def get_audit_logs(x_role: str = Header(default="user")):
    if x_role != "admin":
        raise HTTPException(status_code=403, detail="权限不足：仅管理员可查看安全审计日志")
    logs = read_audit_logs()
    return {"total_blocked": len(logs), "logs": logs}