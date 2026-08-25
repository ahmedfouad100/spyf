from fastapi import FastAPI

app = FastAPI()

@app.get("/")
def root():
    return {"message": "FastAPI is running on Vercel"}

@app.get("/hello")
def hello():
    return {"message": "Hello World"}