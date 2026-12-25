import os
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
memory : list[dict] = []
class ChatReq(BaseModel):
    message:str
@app.post("/chat")
def chat(req:ChatReq):
    memory.append({"role":"user","content":req.message})
    resp = client.chat.completions.create(
        model = os.getenv("LLM_MODEL","Qwen/Qwen2.5-7B-Instruct"),
        messages=memory[-6:],
    )
    reply = resp.choices[0].message.content
    memory.append({"role":"assistant","content":reply})
    return{"reply":reply,"memory_count":len(memory)}
