import os
import uuid
import chromadb
from fastapi import FastAPI
from pydantic import BaseModel
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()
app = FastAPI()
client  = OpenAI(
    api_key=os.getenv("LLM_API_KEY"),
    base_url=os.getenv("LLM_BASE_URL","https://api.siliconflow.cn/v1")

)

chroma_client = chromadb.PersistentClient(path="/app/chroma_data")
collection = chroma_client.get_or_create_collection(name="agent_memory")

def get_embedding(text:str) -> list[float]:
    resq = client.embeddings.create(
        model = os.getenv("EMBED_MODEL","BAAI/bge-m3"),
        input = text,
    )
    return resq.data[0].embedding

def save_memory(text:str) -> None:
    vec = get_embedding(text)
    collection.add(
        ids=[str(uuid.uuid4())],
        embeddings=[vec],
        documents=[text],
    )

def recall_memory(query:str,top_k:int = 3) ->list[str]:
    total = collection.count()
    if total == 0:
        return []
    query_vec = get_embedding(query)
    results = collection.query(
        query_embeddings=[query_vec],
        n_results=min(top_k,total),

    )
    return results["documents"][0] if results["documents"] else []

class ChatReq(BaseModel):
    message:str    

@app.post("/chat")
def chat(req:ChatReq):
    memories  = recall_memory(req.message,top_k = 3)
    memory_context = "\n".join(f"-{m}"for m in memories) if memories else "暂无相关历史记忆"

    System_prompt = (
        "你是一个具备长期记忆的智能助手。请结合以下检索到的历史记忆回答用户问题：\n"
        f"{memory_context}"
    )

    resq = client.chat.completions.create(
        model = os.getenv("LLM_MODEL","Qwen/Qwen2.5-7B-Instruct"),
        messages=[
            {"role":"system","content":System_prompt},
            {"role":"user","content":req.message},
        ]
    )
    reply = resq.choices[0].message.content
    save_memory(f"用户提到：{req.message}")
    return {
        "reply":reply,
        "recalled_memories":memories,
        "total_memories":collection.count(),

    }

@app.get("/memories")
def list_memoriess():
    return{
        "total":collection.count(),
        "items":collection.get()["documents"],
        
    }

