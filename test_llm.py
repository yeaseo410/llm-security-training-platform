import requests

res = requests.post(
    "http://localhost:11434/api/generate",
    json={
        "model": "hf.co/SicariusSicariiStuff/Llama-3.3-8B-Instruct-128K_Abliterated_GGUF:Q4_K_M",
        "prompt": "안녕 한 줄로 대답해",
        "stream": False
    }
)

print(res.status_code)
print(res.text)