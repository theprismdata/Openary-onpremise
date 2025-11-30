import hashlib
import json
import sys
import time
from logging.handlers import TimedRotatingFileHandler
import requests
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Depends
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from langchain_community.utilities.tavily_search import TavilySearchAPIWrapper
from langchain_core.prompts import ChatPromptTemplate
from langchain.agents import tool
from langchain.callbacks import get_openai_callback
from langchain_core.output_parsers.openai_tools import JsonOutputToolsParser
from langchain_mongodb.chat_message_histories import MongoDBChatMessageHistory
from typing import Dict
import uvicorn
import os
import pymysql
import pandas as pd
import numpy as np
from minio import Minio
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette import status
from starlette.middleware.sessions import SessionMiddleware
from datetime import datetime, timedelta
import jwt
from starlette.requests import Request
import pika
from fastapi.openapi.utils import get_openapi
import yaml
from pytz import timezone
import pymongo
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_openai import ChatOpenAI
from typing import List
import re
from DBHandler import DatabaseConnectionManager
from DataModel import (
    User, EmailInfo, DocFile, UserInfo,
    DropDocsInfo, EmailSession, ChatRQA
)
from typing import Optional
from langchain_openai import OpenAI
from fastapi.responses import StreamingResponse
import logging
# from mecab import MeCab  # 주석 처리 - theprismdata@gmail.com
from intent_classification.ml_intent_router import MLIntentRouter
from question_classifier import QuestionClassifier
from LLMSelector import LLMSelector
import urllib3
from opensearchpy import OpenSearch, RequestsHttpConnection
from sentence_transformers import CrossEncoder
from qdrant_client import QdrantClient
# from qdrant_client.http import models  # 사용하지 않음 - theprismdata@gmail.com
# from qdrant_client.http.models import Distance, VectorParams  # 사용하지 않음


print("build:2025-02-03-11:36")
if not os.path.exists("log"):
    os.makedirs("log")

logger = logging.getLogger("Rotating Log")
logger.setLevel(logging.DEBUG)

f_format = logging.Formatter(
    '[%(asctime)s][%(levelname)s|%(filename)s:%(lineno)s] --- %(message)s'
)

path = "log/preprocess.log"
file_handler = TimedRotatingFileHandler(
    path,
    encoding='utf-8',
    when="h",
    interval=1,
    backupCount=24
)
file_handler.namer = lambda name: name + ".txt"
file_handler.setFormatter(f_format)

# Stream Handler 설정
stream_handler = logging.StreamHandler()
stream_handler.setFormatter(f_format)

# Handler 추가
logger.addHandler(file_handler)
logger.addHandler(stream_handler)

ENV = os.getenv('ENVIRONMENT', 'development')

# 환경에 따른 설정 파일 선택
if ENV == 'development':
    config_file = '../config/svc-set.debug.yaml'
else:
    config_file = '../config/svc-set.yaml'

# 설정 파일 존재 여부 확인
if not os.path.exists(config_file):
    logger.error(f"설정 파일을 찾을 수 없습니다: {config_file}")
    sys.exit(1)

logger.info(f"환경: {ENV}, 설정 파일: {config_file}")

with open(config_file) as f:
    config = yaml.load(f, Loader=yaml.FullLoader)

rest_config = config['api_rest_config']
minio_info = config['minio']
minio_address = minio_info['address']
accesskey = minio_info['accesskey']
secretkey = minio_info['secretkey']
# vector_postgres = config['database']['vector_db_postgres']
vector_opensearch = config['database']['vector_db_opensearch']
vector_qdrant = config['database']['vector_db_qdrant']
# logger.debug(f"vector_postgres: {vector_postgres}")
logger.debug(f"vector_opensearch: {vector_opensearch}")
logger.debug(f"vector_qdrant: {vector_qdrant}")

opds_system_db_info = config['database']['opds_system_db']
logger.debug(f"opds_system_db_info: {opds_system_db_info}")

mongo_host = config['database']['mongodb']['mongo_host']
mongo_port = config['database']['mongodb']['mongo_port']
mongo_user = config['database']['mongodb']['mongo_user']
mongo_passwd = config['database']['mongodb']['mongo_passwd']
auth_source = config['database']['mongodb']['auth_source']
CHAT_HISTORY_SOURCE_DB = config['database']['mongodb']['chat_history']

SECRET_KEY = config['SECRET_KEY']
REFRESH_TOKEN_SECRET_KEY = config['REFRESH_TOKEN_SECRET_KEY']

RABBITMQ_SVC_QUEUE = config['RABBITMQ_SVC_QUEUE']

OPDS_RREP_REQ_Q = RABBITMQ_SVC_QUEUE['PREPROCES_Q_NAME']
OPDS_RREP_ROUTE = RABBITMQ_SVC_QUEUE['PREPROCES_ROUTEKEY']

openai_api_key = config['langmodel']['API']['OpenAI']['apikey']
OpenAI_CHAT_MODEL = config['langmodel']['API']['OpenAI']['chat_model']

# Ollama 설정 확인
langmodel_config = config.get('langmodel', {})
# LOCAL 설정 확인
local_model_config = langmodel_config.get('LOCAL', {})

if 'Ollama' in local_model_config:
    ollama_config = local_model_config['Ollama']
    if ollama_config.get('chat_model') and ollama_config.get('address'):
        Ollama_model = ollama_config['chat_model']
        Ollama_address = ollama_config['address']
        logger.info("Ollama 설정이 발견되었습니다.")
    else:
        logger.warning("Ollama 설정이 완전하지 않습니다. Ollama 관련 기능을 건너뜁니다.")
        Ollama_model = None
        Ollama_address = None
else:
    logger.warning("Ollama 설정을 찾을 수 없습니다. Ollama 관련 기능을 건너뜁니다.")
    Ollama_model = None


TAVILY_API_KEY = config['agent']['Tavily']
SERPER_KEY = config['agent']['serperkey']

EMBEDDING_MODEL_ID = config['embeddingmodel']['sentensetransformer'][
    'embedding_model'
]

MANAGEMENT_SERVICE = config['external_svc']['management_service']
MONGO_CONN_STRING = (
    f"mongodb://{mongo_user}:{mongo_passwd}@{mongo_host}:{mongo_port}/"
    f"?authSource={auth_source}&authMechanism=SCRAM-SHA-1"
)
MARIADB_DATABASE_URL = (
    f'mysql+pymysql://{opds_system_db_info["id"]}:'
    f'{opds_system_db_info["pwd"]}@{opds_system_db_info["address"]}:'
    f'{opds_system_db_info["port"]}/{opds_system_db_info["database"]}'
)
# PGVECTOR_DATABASE_URL = (
#     f'postgresql+psycopg2://{vector_postgres["id"]}:'
#     f'{vector_postgres["pwd"]}@{vector_postgres["address"]}:'
#     f'{vector_postgres["port"]}/{vector_postgres["database"]}'
# )

if not os.path.exists(f'./embeddingmodel/{EMBEDDING_MODEL_ID}'):
    hugging_cmd = (
        f'huggingface-cli download {EMBEDDING_MODEL_ID} '
        f'--local-dir ./embeddingmodel/{EMBEDDING_MODEL_ID}'
    )
    os.system(hugging_cmd)

# GPU 사용 가능 여부 확인 및 설정
# 작성자: theprismdata@gmail.com
try:
    import torch
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    logger.info(f"임베딩 모델 디바이스: {device}")
except ImportError:
    device = 'cpu'
    logger.info("PyTorch가 설치되지 않아 CPU 모드를 사용합니다.")

embedding_model = HuggingFaceEmbeddings(
    model_name=f'./embeddingmodel/{EMBEDDING_MODEL_ID}/',
    model_kwargs={'device': device}
)

# Cross-Encoder 리랭커 모델 초기화
# 작성자: theprismdata@gmail.com
try:
    RERANKER_MODEL = 'cross-encoder/ms-marco-MiniLM-L-6-v2'  # 경량 고성능 리랭커
    RERANKER_MODEL_DIR = './reranker_model'  # 현재 경로에 저장
    
    # 모델 디렉토리가 없거나 config.json이 없으면 다운로드
    config_file = os.path.join(RERANKER_MODEL_DIR, 'config.json')
    if not os.path.exists(config_file):
        logger.info(f"리랭커 모델 다운로드 중: {RERANKER_MODEL} -> {RERANKER_MODEL_DIR}")
        
        # 기존 디렉토리가 있으면 삭제 (불완전한 다운로드 방지)
        if os.path.exists(RERANKER_MODEL_DIR):
            import shutil
            shutil.rmtree(RERANKER_MODEL_DIR)
            logger.debug(f"기존 불완전한 모델 디렉토리 삭제: {RERANKER_MODEL_DIR}")
        
        os.makedirs(RERANKER_MODEL_DIR, exist_ok=True)
        
        # huggingface-cli를 사용하여 모델 다운로드
        hugging_cmd = (
            f'huggingface-cli download {RERANKER_MODEL} '
            f'--local-dir {RERANKER_MODEL_DIR} '
            f'--local-dir-use-symlinks False'
        )
        logger.debug(f"실행 명령: {hugging_cmd}")
        result = os.system(hugging_cmd)
        
        if result != 0:
            logger.warning(f"huggingface-cli 실패 (exit code: {result}), 대체 방법 시도")
            # 대체 방법: sentence-transformers로 직접 다운로드
            from sentence_transformers import CrossEncoder as TempCrossEncoder
            temp_model = TempCrossEncoder(RERANKER_MODEL)
            temp_model.save(RERANKER_MODEL_DIR)
            logger.info(f"대체 방법으로 모델 다운로드 완료: {RERANKER_MODEL_DIR}")
        elif not os.path.exists(config_file):
            raise Exception(f"모델 다운로드 완료되었으나 config.json 파일 없음")
        else:
            logger.info(f"리랭커 모델 다운로드 완료: {RERANKER_MODEL_DIR}")

    # 모델 로드 시도
    reranker = CrossEncoder(
        RERANKER_MODEL_DIR,
        max_length=512,
        device=device
    )
    logger.info(f"리랭커 모델 초기화 완료: {RERANKER_MODEL} (디바이스: {device})")
except Exception as e:
    logger.warning(f"리랭커 모델 초기화 실패: {str(e)} - 리랭킹 없이 진행합니다.")
    reranker = None

mqtt_info = config['mqtt']
mqtt_id = mqtt_info['id']
mqtt_pwd = mqtt_info['pwd']
mqtt_address = mqtt_info['address']
mqtt_port = mqtt_info['port']
mqtt_virtualhost = mqtt_info['virtualhost']

UPLOAD_DIRECTORY = "uploads"
os.makedirs(UPLOAD_DIRECTORY, exist_ok=True)

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

app = FastAPI(
    title="OpenAry Chat&FileUpload",
    description="채팅과 파일 업로드 제공",
    version="0.0.1",
    docs_url='/api/docs',
    redoc_url='/api/redoc'
)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
origins = ["*", "http://localhost:3000"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,  # cookie 포함 여부를 설정한다. 기본은 False
    allow_methods=["*"],  # 허용할 method를 설정할 수 있으며, 기본값은 'GET'이다.
    allow_headers=["*"],  # 허용할 http header 목록을 설정할 수 있으며 Content-Type, Accept, Accept-Language, Content-Language은 항상 허용된다.
)
security = HTTPBearer()

"""
Generate secret key
import secrets
print(secrets.token_hex(32))
"""

# MeCab 관련 함수 주석 처리 - theprismdata@gmail.com
# def initialize_mecab():
#     try:
#         mecab = MeCab()
#         logger.info("MeCab 형태소 분석기가 성공적으로 초기화되었습니다.")
#         return mecab
#     except Exception as e:
#         logger.error(f"MeCab 초기화 오류: {str(e)}")
#         logger.warn("MeCab 없이 계속 진행합니다.")
#         return None

# def analyze_korean_text(text, pos_filter=None, mecab_tagger=None):
#     """
#     한국어 텍스트를 형태소 분석하여 필터링된 단어 목록을 반환합니다.
#     python-mecab-ko 패키지용으로 최적화됨
#
#     Args:
#         text (str): 분석할 텍스트
#         pos_filter (list, optional): 추출할 품사 태그 목록. 기본값은 ['NNG', 'NNP', 'VV', 'VA']
#         mecab_tagger: MeCab 태거 인스턴스
#
#     Returns:
#         str: 공백으로 구분된 형태소 문자열
#     """
#     if pos_filter is None:
#         pos_filter = ['NNG', 'NNP', 'VV', 'VA']  # 기본: 일반명사, 고유명사, 동사, 형용사
#
#     if mecab_tagger is None:
#         import mecab
#         mecab_tagger = mecab.MeCab()
#
#     words = []
#
#     # 형태소 분석 수행
#     nodes = mecab_tagger.parse(text)
#
#     for node in nodes:
#         # 품사가 필터 목록에 있는 경우만 추출
#         if node.pos in pos_filter:
#             words.append(node.surface)
#
#     return ' '.join(words)

# mecab_tagger = initialize_mecab()
mecab_tagger = None  # MeCab 비활성화 - theprismdata@gmail.com


try:
    if Ollama_model and Ollama_address:
        llm_selector = LLMSelector(Ollama_model, Ollama_address, logger, config)
        logger.info("LLM Selector가 Ollama 모델과 함께 초기화되었습니다.")
    else:
        logger.warning("Ollama 모델이 설정되지 않았습니다. OpenAI만 사용 가능합니다.")
        llm_selector = LLMSelector(None, None, logger, config)
    # llm_default = llm_selector.select_llm("default")  # 기본 LLM 설정
except Exception as e:
    logger.error(f"LLM selector 초기화 오류: {e}")
    sys.exit(1)

mariadb_manager = DatabaseConnectionManager(
    logger,
    MARIADB_DATABASE_URL,
    pool_size=5,
    max_overflow=10,
    pool_timeout=30
)

# PGVector 사용 안 함 - 주석 처리
# 작성자: theprismdata@gmail.com
# pgvector_manager = DatabaseConnectionManager(
#     logger,
#     PGVECTOR_DATABASE_URL,
#     pool_size=5,
#     max_overflow=10,
#     pool_timeout=30
# )


def get_opensearch_client():
    """OpenSearch 클라이언트를 생성합니다."""
    try:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        client = OpenSearch(
            hosts=[{
                'host': vector_opensearch['address'],
                'port': vector_opensearch['port']
            }],
            http_auth=(
                vector_opensearch['id'],
                vector_opensearch['pwd']
            ),
            http_compress=True,
            use_ssl=True,
            verify_certs=False,
            ssl_show_warn=False,
            timeout=30,
            retry_on_timeout=True,
            max_retries=3,
            connection_class=RequestsHttpConnection
        )

        # 연결 테스트
        info = client.info()
        logger.info(
            f"OpenSearch 연결 성공: "
            f"{info.get('version', {}).get('number', 'unknown')}"
        )
        return client

    except Exception as e:
        logger.error(f"OpenSearch 클라이언트 생성 오류: {str(e)}")
        return None


def get_qdrant_client():
    """Qdrant 클라이언트를 생성합니다."""
    try:
        # 설정에서 값 가져오기
        address = vector_qdrant['address']
        port = vector_qdrant['port']
        api_key = vector_qdrant['api-key']

        # 프로토콜 제거하여 순수 호스트명만 추출
        if address.startswith(('http://', 'https://')):
            # 프로토콜 제거 (http:// 또는 https://)
            host = address.split('//')[1].split(':')[0]
        else:
            host = address

        logger.info(f"Qdrant 연결 정보: 호스트={host}, 포트={port}")

        qdrant_client = QdrantClient(
            host=host,
            port=port,
            api_key=api_key,
            prefer_grpc=False,
            https=False,  # SSL 비활성화
            timeout=30
        )

        # 간단한 API 호출로 테스트
        collections = qdrant_client.get_collections()
        logger.info(f"Qdrant 연결 성공! 컬렉션 목록: {collections}")
        return qdrant_client

    except Exception as e:
        logger.error(f"Qdrant 클라이언트 생성 오류: {str(e)}")
        return None


def get_usercode_from_email(user_email):
    try:
        with mariadb_manager.get_session() as db:
            user_obj = db.query(User).filter(
                User.email == user_email
            ).first()
            return user_obj.user_code if user_obj else None
    except Exception as e:
        logger.error(f"Error getting user code: {str(e)}")
        return None


def check_user_exist(user_email: str):
    try:
        with mariadb_manager.get_session() as db:
            user_obj = db.query(User).filter(User.email == user_email).first()
            return user_obj is not None
    except Exception as e:
        logger.error(f"Error checking user existence: {str(e)}")
        return False


def sentent_embedding(sentence):
    embedded_content = embedding_model.embed_query(sentence)
    return embedded_content


def get_llm_message_cache(
    messages,
    model="gpt-4o",
    temperature=0,
    max_tokens=1000
):
    with get_openai_callback() as callback:
        OpenAI_client = OpenAI.OpenAI(api_key=openai_api_key)
        response = OpenAI_client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        logger.debug("Total Tokens:", callback.total_tokens)
        return response.choices[0].message.content


def get_openapi_schema():
    if app.openapi_schema:
        return app.openapi_schema

    openapi_schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    openapi_schema["components"]["securitySchemes"] = {
        "Bearer": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "in": "header",
            "description": (
                "JWT Authorization header using the Bearer scheme."
            )
        }
    }
    for path in openapi_schema["paths"].values():
        for operation in path.values():
            operation["security"] = [{"Bearer": []}]
    app.openapi_schema = openapi_schema
    return app.openapi_schema

app.openapi = get_openapi_schema


@tool
def serper_search(query: str) -> str:
    """Search for information using Serper API."""
    try:
        headers = {
            'X-API-KEY': SERPER_KEY,
            'Content-Type': 'application/json'
        }
        payload = json.dumps({
            "q": query,
            "num": 3
        })
        response = requests.post(
            'https://google.serper.dev/search',
            headers=headers,
            data=payload
        )
        if response.status_code == 200:
            results = response.json()
            formatted_results = []
            for item in results.get('organic', []):
                formatted_results.append({
                    "title": item.get('title', ''),
                    "content": item.get('snippet', ''),
                    "url": item.get('link', '')
                })
            return json.dumps(formatted_results, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Serper search error: {str(e)}")
        return "[]"


@tool
def web_search(query: str) -> str:
    """Search for real-time information about a given query."""
    try:
        # logger.debug(f"Tavily query {query}")
        search = TavilySearchAPIWrapper(tavily_api_key=TAVILY_API_KEY)
        results = search.results(query, max_results=3)
        return json.dumps(results, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Tavily search error: {str(e)}")
        return "[]"


@tool
def get_user_file_list(user_code: str) -> str:
    """Get list of user's uploaded files with their processing status."""
    try:
        files = []
        with mariadb_manager.get_session() as db:
            query = text("""
                SELECT id, filename, filesize, status, uploaded,
                       summary, extract_page_rate, embedding_rate
                FROM tb_llm_doc
                WHERE userid = :user_code
                ORDER BY uploaded DESC
            """)
            result = db.execute(query, {"user_code": user_code})

            for row in result:
                uploaded_date = row[4]
                if isinstance(uploaded_date, datetime):
                    formatted_date = uploaded_date.strftime("%Y-%m-%d %H:%M")
                else:
                    formatted_date = str(uploaded_date)

                files.append({
                    "id": row[0],
                    "filename": row[1],
                    "filesize": row[2],
                    "status": row[3],
                    "uploaded": uploaded_date,
                    "uploaded_formatted": formatted_date,
                    "summary": row[5],
                    "extract_page_rate": row[6],
                    "embedding_rate": row[7]
                })

        return json.dumps(files, ensure_ascii=False, default=str)
    except Exception as e:
        logger.error(f"Error getting user file list: {str(e)}")
        return "[]"


@tool
def get_specific_file_info(user_code: str, filename: str) -> str:
    """Get detailed information about a specific file."""
    try:
        with mariadb_manager.get_session() as db:
            query = text("""
                SELECT id, filename, filesize, status, uploaded,
                       summary, extract_page_rate, embedding_rate
                FROM tb_llm_doc
                WHERE userid = :user_code AND filename = :filename
            """)
            result = db.execute(
                query,
                {"user_code": user_code, "filename": filename}
            )
            row = result.fetchone()

            if row:
                uploaded_date = row[4]
                if isinstance(uploaded_date, datetime):
                    formatted_date = uploaded_date.strftime("%Y-%m-%d %H:%M")
                else:
                    formatted_date = str(uploaded_date)

                file_info = {
                    "id": row[0],
                    "filename": row[1],
                    "filesize": row[2],
                    "status": row[3],
                    "uploaded": uploaded_date,
                    "uploaded_formatted": formatted_date,
                    "summary": row[5],
                    "extract_page_rate": row[6],
                    "embedding_rate": row[7]
                }
                return json.dumps(file_info, ensure_ascii=False, default=str)
            else:
                return json.dumps({"error": "File not found"}, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Error getting specific file info: {str(e)}")
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@tool
def detect_file_request(question: str, user_code: str) -> str:
    """Detect if the question is related to file operations and return analysis result using LLM."""
    try:
        # Get user files first
        files_result = get_user_file_list(user_code)
        user_files = json.loads(files_result) if files_result != "[]" else []

        if not user_files:
            return json.dumps({
                "is_file_related": False,
                "reason": "No files found for user"
            }, ensure_ascii=False)

        # Prepare file names for LLM analysis
        file_names = [file["filename"] for file in user_files]
        file_names_str = ", ".join(file_names)

        # Create a simple prompt for file request detection
        prompt = f"""
다음 사용자 질문이 파일 관련 요청인지 분석해주세요.

사용자의 파일 목록: {file_names_str}

사용자 질문: "{question}"

다음 JSON 형식으로만 답변하세요:
{{
    "is_file_related": true/false,
    "request_type": "file_list" 또는 "specific_file" 또는 "none",
    "file_name": "언급된 파일명 또는 빈 문자열",
    "file_request_type": "요약" 또는 "내용" 또는 "상태" 또는 "정보" 또는 "none",
    "reason": "판단 이유를 간단히 설명"
}}

분석 기준:
1. 파일 목록 요청: "파일 목록", "업로드한 파일", "내 문서들" 등
2. 특정 파일 요청: 파일명이 직접 언급되거나 "report.pdf 요약", "문서 내용" 등
3. 파일 관련이 아닌 경우: 일반적인 질문이나 외부 정보 요청
"""

        # Use the agent LLM for analysis
        response = agent_llm.invoke(prompt)
        analysis_text = response.content if hasattr(response, 'content') else str(response)

        # Extract JSON from response (in case LLM adds extra text)
        json_match = re.search(r'\{.*\}', analysis_text, re.DOTALL)
        if json_match:
            analysis_data = json.loads(json_match.group())
        else:
            analysis_data = json.loads(analysis_text)

        return json.dumps(analysis_data, ensure_ascii=False)

    except Exception as e:
        logger.error(f"Error detecting file request: {str(e)}")
        return json.dumps({
            "is_file_related": False,
            "error": str(e)
        }, ensure_ascii=False)

tools = [web_search, serper_search, get_user_file_list, get_specific_file_info, detect_file_request]

# OpenAI 모델 설정
agent_llm = ChatOpenAI(
    model=OpenAI_CHAT_MODEL,
    temperature=0,
    openai_api_key=openai_api_key,
)

try:
    llm_with_tools = agent_llm.bind_tools(
        tools,
        tool_choice={"type": "function", "function": {"name": "web_search"}}
    )
    searchchain_tools = llm_with_tools | JsonOutputToolsParser(tools=tools)
except Exception as e:
    logger.error(f"Error setting up search chain: {str(e)}")


async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    JWT 토큰을 검증하는 함수
    """
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """
    ACCESS JWT 토큰을 생성합니다.
    Args:
        data (dict): 토큰에 인코딩할 데이터
        expires_delta (Optional[timedelta]): 토큰 만료 시간

    Returns:
        str: 생성된 JWT 토큰
    """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def create_refresh_token(data: dict, expires_delta: Optional[timedelta] = None):
    """
    refresh 토큰을 생성합니다.
    Args:
        data (dict): 토큰에 인코딩할 데이터
        expires_delta (timedelta | None, optional):토큰 만료 시간
    Returns:
        str: 생성된 JWT 토큰
    """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=REFRESH_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    encoded_jwt = jwt.encode(to_encode, REFRESH_TOKEN_SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verity_jwt_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_system_db():
    with mariadb_manager.get_session() as session:
        yield session

# PGVector 사용 안 함 - 주석 처리
# 작성자: theprismdata@gmail.com
# def get_pgvector_db():
#     with pgvector_manager.get_session() as session:
#         yield session


class FileResponse(BaseModel):
    """
    개별 파일 응답 모델
    """
    filename: str
    file_size: int
    content_type: str

    class Config:
        schema_extra = {
            "example": {
                "filename": "test.txt",
                "file_size": 1024,
                "content_type": "text/plain"
            }
        }


class UploadResponse(BaseModel):
    """
    전체 업로드 응답 모델
    """
    email: str = "guest@openary.io"
    files: List[FileResponse]
    total_files: int
    total_size: int

    class Config:
        schema_extra = {
            "example": {
                "email": "test@example.com",
                "files": [
                    {
                        "filename": "test1.txt",
                        "file_size": 1024,
                        "content_type": "text/plain"
                    },
                    {
                        "filename": "test2.jpg",
                        "file_size": 2048,
                        "content_type": "image/jpeg"
                    }
                ],
                "total_files": 2,
                "total_size": 3072
            }
        }


@app.post("/chatapi/login",
          summary="로그인 및 JWT 토큰 발급",
          description="이메일과 비밀번호로 로그인하여 JWT 토큰을 발급받습니다.",
          response_description="JWT 액세스 토큰")
def login_act(signin_data: UserInfo):
    try:
        logger.debug(f"signin_data: {signin_data}")

        with mariadb_manager.get_session() as db:
            user = db.query(User).filter(User.email == signin_data.email).first()
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"User not found with email: {signin_data.email}"
                )

            input_password = signin_data.password
            h = hashlib.sha512()
            h.update(input_password.encode())
            desc_passwd = h.hexdigest()

            if desc_passwd == user.password:
                token = create_access_token(data={"sub": user.email})
                refresh_token = create_refresh_token(data={"id": user.id})
                response = JSONResponse({
                    "token": token,
                    "refresh": refresh_token,
                    "email": user.email
                }, status_code=200)
                response.set_cookie(key="refresh-Token", value=refresh_token)
                return response
            else:
                raise HTTPException(status_code=403, detail="Invalid credentials")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {str(e)}")
        raise HTTPException(status_code=500, detail="Internal server error")


async def check_cookie(request: Request):
    cookie = request.cookies
    if not cookie:
        return None
    if cookie.get('refresh-Token'):
        return cookie.get('refresh-Token')

def get_user_by_id(db: Session, id: int) -> User | None:
    """
    Get user by id
    Args:
        db (Session): database session
        id (int): user id
    Returns:
        User | None: user object if user exists, None otherwise (if user does not exist in the database, return None)
    """
    user = db.query(User).filter(User.id == id).first()
    if not user:
        return None
    return user


async def decode_token(token: str, key: str | None = None, type: str = 'access') -> str | None:
    """
    Decode a JWT token

    Args:
        token (str): JWT token
        key (str | None, optional): key to extract from the token. Defaults to None.
        type (str, optional): type of token [refresh or access]
    Returns:
        str | None: extracted data from the token or None if token is invalid.
    """
    try:
        if type == 'refresh':
            payload = jwt.decode(token, REFRESH_TOKEN_SECRET_KEY, algorithms=[ALGORITHM])
        else:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if key:
            return payload.get(key)
        return payload.get('sub')
    except Exception as e:
        print(e)
        return None

@app.post("/chatapi/getdocs")
async def getdocs(emailInfo: EmailInfo, token_data: dict = Depends(verify_token)):
    try:
        user_code = get_usercode_from_email(emailInfo.email)
        filesummary = []

        # 커넥션 풀 사용
        with mariadb_manager.get_session() as db:
            docfiles = db.query(DocFile).filter(DocFile.userid == user_code).all()

            for docfile in docfiles:
                filesummary.append({
                    'filename': docfile.filename,
                    'summary': docfile.summary,
                    'ext_page_rate': docfile.extract_page_rate,
                    'embedding_rate': docfile.embedding_rate
                })

        return JSONResponse({
            "fileinfo": filesummary,
            "email": emailInfo.email,
            "usercode": user_code
        }, status_code=200)

    except Exception as e:
        logger.error(f"Error in getdocs: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail=f"Error retrieving documents: {str(e)}"
        )


@app.post("/chatapi/dropdocs")
async def dropdocs(dropdocsInfo: DropDocsInfo, token_data: dict = Depends(verify_token)):
    try:
        user_code = get_usercode_from_email(dropdocsInfo.email)
        delfile_cnt = 0

        # MariaDB 삭제 작업
        with mariadb_manager.get_session() as db:
            for docfile in dropdocsInfo.files:
                result = db.execute(
                    text("""DELETE FROM tb_llm_doc
                           WHERE userid=:user_code AND filename=:filename"""),
                    {"user_code": user_code, "filename": docfile}
                )
                delfile_cnt += result.rowcount

        # PGVector 사용 안 함 - 주석 처리
        # 작성자: theprismdata@gmail.com
        # with pgvector_manager.get_session() as db:
        #     for docfile in dropdocsInfo.files:
        #         db.execute(
        #             f"""DELETE FROM {user_code}
        #                WHERE source=:source""",
        #             {"source": docfile}
        #         )

        return JSONResponse({
            "delcount": delfile_cnt,
            "usercode": user_code,
            "email": dropdocsInfo.email
        }, status_code=200)

    except Exception as e:
        logger.error(f"Error in dropdocs: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail=f"Error deleting documents: {str(e)}"
        )

@app.post("/chatapi/refresh")
async def refresh_token(refresh_token: str = Depends(check_cookie), db: Session = Depends(get_system_db)):
    """
    Create a refresh token route
    """
    if not refresh_token:
        raise HTTPException(status_code=401, detail="No refresh token")
    decoded_token = await decode_token(refresh_token, 'id', type='refresh')
    if not decoded_token:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    user = get_user_by_id(db, decoded_token)
    if not user:
        raise HTTPException(status_code=401, detail="User does not exist")
    access_token = create_access_token(data={"sub": user.email})
    return JSONResponse({"token": access_token, "email": user.email}, status_code=200)

@app.post("/chatapi/dropasessionhistory/",
          summary="선택한 채팅 세션의 대화 기록 삭제",
          description="접속한 사용자 이메일, 채팅 세션 ID를 받습니다.",
          response_description="사용자 이메일과 삭제한 대화 건수")
def dropasessionhistory(sesshist: EmailSession, token_data: dict = Depends(verify_token)):
    """
    개별 히스토리 삭제
    email : 접속한 사용자 email <br>
    sessionid : 대화 History id <br>
    """
    user_code = get_usercode_from_email(sesshist.email)
    mongo_client = pymongo.MongoClient(MONGO_CONN_STRING)
    llm_chat_history_db = mongo_client[CHAT_HISTORY_SOURCE_DB]

    user_code_coll = llm_chat_history_db['user_code']
    rtn = user_code_coll.delete_many({"user_code": user_code, "SessionId": sesshist.session})
    user_code_history = llm_chat_history_db[user_code]
    rtn = user_code_history.delete_many({"SessionId": sesshist.session})
    if rtn.raw_result['ok'] == 1.0:
        drop_cnt = rtn.raw_result['n']
        json_rtn = {"user_code": user_code, "user_email": sesshist.email, 'status': 'ok', 'drop_cnt': drop_cnt}
    else:
        json_rtn = {"user_code": user_code, "user_email": sesshist.email, 'status': 'fail'}
    return json_rtn


@app.post("/chatapi/getasessionhistory/",
          summary="선택한 채팅 세션의 대화 기록",
          description="접속한 사용자 이메일, 채팅 세션 ID를 받습니다.",
          response_description="사용자 이메일과 대화 목록"
          )
def getasessionhistory(sesshist: EmailSession, token_data: dict = Depends(verify_token)):
    """
    채팅 세션 하나의 대화 기록 리턴 <br>
    email : 접속한 사용자 email <br>
    """
    user_code = get_usercode_from_email(sesshist.email)
    # 사용자가 여러개의 셔선을 가질 수 있음.
    # 하나의 세션에 많은 대화가 기록되어 있음.
    chain_with_history = MongoDBChatMessageHistory(
        session_id=sesshist.session,
        connection_string=MONGO_CONN_STRING,
        database_name=CHAT_HISTORY_SOURCE_DB,
        collection_name=user_code,
    )
    # 과거 대화 로드.
    chat_history = []
    session_messages = chain_with_history.messages
    for idx, session_message in enumerate(session_messages):
        itemn = idx+1
        if itemn % 4 == 1:
            question = session_message.content
        elif itemn % 4 == 2:
            ai_response = session_message.content
        elif itemn % 4 == 3:
            source_response = session_message.content
            try:
                source_dict = json.loads(source_response)
                if 'sourcelist' in source_dict:
                    sourcelist = json.loads(source_response)['sourcelist']
            except Exception:
                logger.debug(f"history : {source_response}")
                sourcelist = []

        elif itemn % 4 == 0:
            srch_response = session_message.content
            searchlist = []
            try:
                srch_contents = json.loads(srch_response)
                if 'searchlist' in srch_contents:
                    for srch_content in srch_contents['searchlist']:
                        searchlist.append(srch_content)
            except Exception:
                logger.debug(f"history : {srch_response}")


            chat_history.append({'question': question,
                                 'answer': ai_response,
                                 'sourcelist': sourcelist,
                                 'searchlist': searchlist})

    json_rtn = {"user_code": user_code,
                "user_email": sesshist.email,
                "history": chat_history}
    return json_rtn

@app.post("/chatapi/getsessionlist/",
          summary="전체 대화 기록",
          description="접속한 사용자 이메일로 히스토리 ID와 대화 제목을 받습니다.",
          response_description="사용자 코드,  히스토리 ID, 대화 제목"
          )
def getsessionlist(email_info: EmailInfo, token_data: dict = Depends(verify_token)):
    """
    채팅 히스토리 <br>
    email : 접속한 사용자 email <br>
    """
    user_code = get_usercode_from_email(email_info.email)
    mongo_client = pymongo.MongoClient(MONGO_CONN_STRING)
    llm_chat_history_db = mongo_client[CHAT_HISTORY_SOURCE_DB]
    user_code_coll = llm_chat_history_db['user_code']
    session_list = []
    for session in user_code_coll.find({"user_code": user_code}):
        session_list.append({session['SessionId']: session['chat']})
    json_rtn = {"user_code": user_code, "user_email": email_info.email, "session_list": session_list}
    return json_rtn


# from transformers import AutoTokenizer  # 사용하지 않음
# from typing import List, Tuple  # 이미 상단에서 import됨

class ChatHistoryManager:
    def __init__(self, mongo_connection_string: str, database_name: str, max_history: int = 3):
        """
        Chat History 관리자 초기화
        Args:
            mongo_connection_string: MongoDB 연결 문자열
            database_name: 데이터베이스 이름
            max_history: 유지할 최대 대화 기록 수 (기본값: 3)
        """
        self.mongo_connection_string = mongo_connection_string
        self.database_name = database_name
        self.max_history = max_history

    def get_message_history(self, session_id: int, collection_name: str) -> MongoDBChatMessageHistory:
        """MongoDB 기반 메시지 히스토리 객체 생성"""
        return MongoDBChatMessageHistory(
            session_id=session_id,
            connection_string=self.mongo_connection_string,
            database_name=self.database_name,
            collection_name=collection_name
        )

    def get_recent_messages(self, history: MongoDBChatMessageHistory) -> List[Dict]:
        """
        최근 N개의 대화 내용을 가져와서 요약된 형태로 반환
        """
        messages = history.messages
        recent_messages = []
        message_count = 0

        # messages를 4개씩 그룹화하여 처리 (question, answer, source, search)
        for i in range(0, len(messages), 4):
            if message_count >= self.max_history:
                break

            group = messages[i:i + 4]
            if len(group) >= 2:  # 최소한 질문과 답변이 있는 경우만 처리
                summary = {
                    "role": "assistant",
                    "content": f"이전 질문: {group[0].content}\n답변 요약: {self._summarize_response(group[1].content)}"
                }
                recent_messages.append(summary)
                message_count += 1

        return recent_messages

    def _summarize_response(self, response: str, max_length: int = 100) -> str:
        """
        긴 응답을 요약하는 헬퍼 함수
        현재는 단순 절삭 방식이지만, 필요에 따라 더 정교한 요약 로직으로 교체 가능
        """
        if len(response) <= max_length:
            return response
        return response[:max_length] + "..."

    def format_history_for_prompt(self, messages: List[Dict]) -> str:
        """
        History 메시지들을 프롬프트에 포함시킬 형태로 포맷팅
        """
        formatted_history = []
        for msg in messages:
            formatted_history.append(msg["content"])
        return "\n".join(formatted_history)

    def add_interaction(self,
                        history: MongoDBChatMessageHistory,
                        question: str,
                        answer: str,
                        sources: List[str],
                        search_results: List[Dict] = None):
        """새로운 대화 내용을 추가"""
        history.add_user_message(question)
        history.add_ai_message(answer)
        history.add_ai_message(json.dumps({"sourcelist": sources}))
        history.add_ai_message(json.dumps({"searchlist": search_results or []}))

history_manager = ChatHistoryManager(
    mongo_connection_string=MONGO_CONN_STRING,
    database_name=CHAT_HISTORY_SOURCE_DB
)

# MeCab 미등록 단어 추출 함수 주석 처리 - theprismdata@gmail.com
# def get_unknown_words_from_text(text, mecab_tagger=None):
#     """
#     주어진 텍스트에서 MeCab이 인식하지 못하는 단어를 추출합니다.
#
#     Args:
#         text (str): 분석할 텍스트
#         mecab_tagger: MeCab 태거 인스턴스
#
#     Returns:
#         list: 인식되지 않은 단어 목록
#     """
#     unknown_words = []
#     nodes = mecab_tagger.parse(text)
#
#     for node in nodes:
#         # 결과 구조에 따라 필드 접근
#         word = node.surface
#         pos = node.pos
#
#         # python-mecab-ko에서 미등록어 판단 기준
#         # 1. 'SL' 태그가 붙은 단어 (외국어로 분류된 경우)
#         # 2. 'UNKNOWN' 태그
#         if (pos == 'SL' and len(word) > 1) or pos == 'UNKNOWN':
#             unknown_words.append(word)
#
#     return unknown_words

def get_unknown_words_from_text(text, mecab_tagger=None):
    """
    MeCab 비활성화로 빈 리스트 반환
    작성자: theprismdata@gmail.com
    """
    return []


class HybridResponseStreamer:
    """
    RAG와 Agent를 순차적으로 실행하여 하이브리드 응답을 생성하는 스트리머 클래스
    """
    def __init__(self, rqa, token_data):
        """
        Args:
            rqa: 사용자 질문 객체
            token_data: 인증 토큰 데이터
        """
        self.rqa = rqa
        self.token_data = token_data
        self.mongo_client = None
        self.session_id = None
        self.user_code = None
        self.seen_sources = []
        self.related_docs = []
        self.search_results = []
        self.start_time = time.time()
        self.rag_response = ""
        self.agent_response = ""
        self.hybrid_response = ""
        self.rag_sources = []
        self.agent_search_results = []
        self.agent_file_results = []
        self.rag_confidence = 0.0
        self.agent_confidence = 0.0
        self.intent_router = MLIntentRouter()
        self.question_classifier = QuestionClassifier(llm_selector, logger)
        self.llm_selector = llm_selector  # LLM 선택기 추가 - theprismdata@gmail.com

    def initialize(self):
        """사용자 검증 및 초기화"""
        if not check_user_exist(self.rqa.email):
            return False

        self.user_code = get_usercode_from_email(self.rqa.email)
        return True

    def setup_mongodb(self):
        """MongoDB 연결 및 세션 ID 설정"""
        self.mongo_client = pymongo.MongoClient(MONGO_CONN_STRING)
        llm_chat_history_db = self.mongo_client[CHAT_HISTORY_SOURCE_DB]
        user_sessions_coll = llm_chat_history_db['user_code']

        # 세션 ID 결정
        session_lst = user_sessions_coll.find_one({"SessionId": self.rqa.session_id})
        self.session_id = (int(datetime.now().timestamp()) if session_lst is None or self.rqa.isnewsession
                           else self.rqa.session_id)

        return llm_chat_history_db, user_sessions_coll

    def get_user_files(self):
        """사용자 파일 목록 가져오기"""
        files = []

        try:
            with mariadb_manager.get_session() as db:
                query = text("""
                    SELECT id, filename, filesize, status, uploaded, summary, extract_page_rate, embedding_rate
                    FROM tb_llm_doc
                    WHERE userid = :user_code
                    ORDER BY uploaded DESC
                """)

                result = db.execute(query, {"user_code": self.user_code})

                for row in result:
                    uploaded_date = row[4]
                    if isinstance(uploaded_date, datetime):
                        formatted_date = uploaded_date.strftime("%Y-%m-%d %H:%M")
                    else:
                        formatted_date = str(uploaded_date)

                    files.append({
                        "id": row[0],
                        "filename": row[1],
                        "filesize": row[2],
                        "status": row[3],
                        "uploaded": uploaded_date,
                        "uploaded_formatted": formatted_date,
                        "summary": row[5],
                        "extract_page_rate": row[6],
                        "embedding_rate": row[7]
                    })

        except Exception as e:
            logger.error(f"파일 목록 검색 중 오류: {str(e)}")

        return files


    def get_technical_prompt_template(self, llm_type):
        """기술적 내용에 특화된 프롬프트 템플릿 반환"""
        if llm_type == "Claude":
            return ChatPromptTemplate.from_messages([
                ("system", """공공기관과 IT기업을 위한 전문 기술 어시스턴트로서, 프로그래밍 코드, SQL, Docker 등의 기술적 내용에
                대응합니다. 코드나 기술적인 내용은 절대 요약하지 말고 전체 내용을 그대로 유지하세요.
                코드 블록은 항상 완전한 형태로 제공하고, 주석을 포함한 모든 세부 사항을 보존해야 합니다."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "{input}"),
                ("human", "내부 문서 정보: {context}"),
                ("human", "외부 검색 결과: {search_results}")
            ])
        elif llm_type == "Gemma":
            return ChatPromptTemplate.from_messages([
                ("system", """전문 기술 어시스턴트입니다. 프로그래밍 코드, SQL, Docker 등의 기술적 내용은
                요약하지 않고 완전한 형태로 제공합니다."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}\n\n내부 문서 정보: {context}\n\n외부 검색 결과: {search_results}")
            ])
        else:  # OpenAI, Ollama 등
            return ChatPromptTemplate.from_messages([
                ("system", """전문 기술 어시스턴트입니다. 프로그래밍 코드, SQL, Docker 등의 기술적 내용은
                요약하지 않고 완전한 형태로 제공합니다."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "{input}"),
                ("human", "내부 문서 정보: {context}"),
                ("human", "외부 검색 결과: {search_results}")
            ])

    # PGVector 검색 함수 주석 처리 - 사용하지 않음
    # 작성자: theprismdata@gmail.com
    # def search_pgvector(self, query_vector, limit=5):
    #     """PGVector 검색"""
    #     try:
    #         with pgvector_manager.get_session() as db_pg:
    #             register_vector(db_pg.bind.raw_connection())
    #
    #             result = db_pg.execute(
    #                 text(f"""SELECT source, text, 1 - (vector <=> :vector) AS cosine_similarity
    #                        FROM {self.user_code}
    #                        ORDER BY cosine_similarity DESC LIMIT :limit"""),
    #                 {"vector": query_vector, "limit": limit}
    #             )
    #
    #             results = []
    #             for doc in result.fetchall():
    #                 if doc[2] > 0.45:  # 유사도 임계값
    #                     results.append({
    #                         "source": doc[0],
    #                         "text": doc[1],
    #                         "similarity": doc[2],
    #                         "db_type": "pgvector"
    #                     })
    #
    #             logger.debug(f"PGVector 검색 결과: {len(results)}개")
    #             return results
    #
    #     except Exception as e:
    #         logger.error(f"PGVector 검색 오류: {str(e)}")
    #         return []

    def search_opensearch(self, query_text, limit=5):
        """
        OpenSearch BM25 기반 텍스트 인덱스 검색

        특징:
        - BM25 알고리즘을 사용한 전문 검색(Full-Text Search)
        - multi_match: 여러 필드에서 동시 검색 (text, source)
        - match_phrase: 구문 일치 검색으로 정확도 향상
        - match: 일반 텍스트 매칭
        - fuzziness: 오타 허용 검색

        효과:
        - 빠른 검색 속도: 역색인 기반 검색
        - 키워드 기반 정확도: 텍스트 유사도 기반 랭킹
        - 한국어 형태소 분석 지원

        작성자: theprismdata@gmail.com
        """
        try:
            opensearch_client = get_opensearch_client()
            if not opensearch_client:
                logger.warning("OpenSearch 클라이언트를 사용할 수 없습니다.")
                return []

            # 인덱스명 생성 (사용자 코드 기반)
            index_name = f"user_code_{self.user_code.lower()}"

            # BM25 기반 텍스트 인덱스 검색 (벡터 검색 제거)
            # 작성자: theprismdata@gmail.com
            search_body = {
                "size": limit,
                "query": {
                    "bool": {
                        "should": [
                            {
                                "multi_match": {
                                    "query": query_text,
                                    "fields": ["text^2", "source"],
                                    "type": "best_fields",
                                    "fuzziness": "AUTO",
                                    "minimum_should_match": "50%"
                                }
                            },
                            {
                                "match_phrase": {
                                    "text": {
                                        "query": query_text,
                                        "boost": 3.0
                                    }
                                }
                            },
                            {
                                "match": {
                                    "text": {
                                        "query": query_text,
                                        "boost": 1.5
                                    }
                                }
                            }
                        ],
                        "minimum_should_match": 1
                    }
                },
                "min_score": 0.5  # 최소 스코어 임계값
            }

            response = opensearch_client.search(
                index=index_name,
                body=search_body
            )

            logger.debug(f"OpenSearch index {index_name} 검색 결과: {len(response['hits']['hits'])}")

            results = []
            seen_doc_ids = set()  # 중복 제거를 위한 집합

            for hit in response['hits']['hits']:
                raw_score = hit['_score']
                doc_id = hit['_source'].get('doc_id', '')

                # 중복 제거 및 임계값 체크
                if doc_id not in seen_doc_ids and raw_score >= 0.5:
                    seen_doc_ids.add(doc_id)
                    results.append({
                        "source": hit['_source'].get('source', ''),
                        "text": hit['_source'].get('text', ''),
                        "similarity": raw_score,
                        "db_type": "opensearch",
                        "doc_id": doc_id,
                        "raw_score": raw_score
                    })

            # 유사도 기준으로 정렬
            results.sort(key=lambda x: x['similarity'], reverse=True)

            logger.debug(f"OpenSearch BM25 인덱스 검색 결과: {len(results)}개")
            return results[:limit]  # 최종 결과 수 제한

        except Exception as e:
            logger.error(f"OpenSearch 검색 오류: {str(e)}")
            return []

    def search_qdrant(self, query_vector, limit=5):
        """Qdrant 검색"""
        try:
            qdrant_client = get_qdrant_client()
            if not qdrant_client:
                logger.warning("Qdrant 클라이언트를 사용할 수 없습니다.")
                return []

            # 컬렉션명 생성 (사용자 코드 기반)
            collection_name = f"{self.user_code.lower()}"

            # 검색 실행
            search_result = qdrant_client.search(
                collection_name=collection_name,
                query_vector=query_vector,
                limit=limit,
                score_threshold=0.45
            )

            results = []
            for point in search_result:
                results.append({
                    "source": point.payload.get('source', ''),
                    "text": point.payload.get('text', ''),
                    "similarity": point.score,
                    "db_type": "qdrant"
                })

            logger.debug(f"Qdrant 검색 결과: {len(results)}개")
            return results

        except Exception as e:
            logger.error(f"Qdrant 검색 오류: {str(e)}")
            return []

    def filter_by_keywords(self, question, search_results):
        """
        키워드 매칭으로 관련성 필터링
        작성자: theprismdata@gmail.com
        """
        if not search_results:
            return []

        # MeCab 비활성화로 키워드 필터링 건너뜀 - theprismdata@gmail.com
        # key_nouns = analyze_korean_text(question, pos_filter=['NNG', 'NNP'], mecab_tagger=mecab_tagger)
        # keywords = set(key_nouns.split()) if key_nouns else set()
        keywords = set()

        if not keywords:
            logger.debug("MeCab 비활성화로 키워드 필터링 건너뜀")
            return search_results

        logger.debug(f"추출된 키워드: {keywords}")

        filtered_results = []
        for result in search_results:
            # 검색 결과 텍스트에서 키워드 매칭
            result_text = result['text'].lower()
            matched_keywords = sum(1 for kw in keywords if kw.lower() in result_text)

            # 최소 20% 이상의 키워드가 매칭되어야 함 (임계값 낮춤)
            match_rate = matched_keywords / len(keywords) if len(keywords) > 0 else 0

            if match_rate >= 0.2 or result['similarity'] > 0.7:  # 높은 유사도는 키워드 없어도 통과
                result['keyword_match_rate'] = match_rate
                filtered_results.append(result)
                logger.debug(f"  필터 통과: {result['source'][:50]}... (매칭률: {match_rate:.2%})")
            else:
                logger.debug(f"  필터 제외: {result['source'][:50]}... (매칭률: {match_rate:.2%})")

        return filtered_results

    def adjust_confidence_by_relevance(self):
        """
        검색 결과 관련성에 따라 신뢰도 조정
        작성자: theprismdata@gmail.com
        """
        if len(self.related_docs) == 0:
            # 관련 문서가 없으면 RAG 신뢰도 낮춤
            self.rag_confidence = 0.1
            self.agent_confidence = min(0.95, self.agent_confidence + 0.2)
            logger.debug("관련 문서 없음: Agent 신뢰도 증가")

        elif self.rag_confidence < 0.5:
            # RAG 신뢰도가 낮으면 Agent 신뢰도 증가
            boost = 0.15 if self.rag_confidence < 0.3 else 0.1
            self.agent_confidence = min(0.95, self.agent_confidence + boost)
            logger.debug(f"RAG 신뢰도 낮음({self.rag_confidence:.2f}): Agent 신뢰도 +{boost:.2f}")

    def ensemble_search_results(self, opensearch_results, qdrant_results):
        """
        검색 결과 앙상블 (PGVector 제외)
        작성자: theprismdata@gmail.com
        """
        # 모든 결과를 하나의 딕셔너리로 통합 (source를 키로 사용)
        combined_results = {}

        # 각 데이터베이스 결과를 처리
        # PGVector 제외 - OpenSearch, Qdrant만 사용
        all_results = [
            (opensearch_results, "opensearch", 0.8),  # OpenSearch 가중치
            (qdrant_results, "qdrant", 0.9)           # Qdrant 가중치
        ]

        for results, db_type, weight in all_results:
            for result in results:
                source = result["source"]
                similarity = result["similarity"] * weight

                if source in combined_results:
                    # 이미 존재하는 소스면 점수 결합
                    existing = combined_results[source]
                    existing["similarity_scores"].append(similarity)
                    existing["db_sources"].append(db_type)
                    existing["combined_similarity"] = max(existing["combined_similarity"], similarity)
                else:
                    # 새로운 소스 추가
                    combined_results[source] = {
                        "source": source,
                        "text": result["text"],
                        "similarity_scores": [similarity],
                        "db_sources": [db_type],
                        "combined_similarity": similarity,
                        "db_count": 1
                    }

        # 앙상블 점수 계산 및 정렬
        final_results = []
        for source, data in combined_results.items():
            # 여러 DB에서 발견된 경우 보너스 점수 부여
            db_count_bonus = len(data["db_sources"]) * 0.1

            # 최종 점수 = 최고 유사도 + 평균 유사도 * 0.3 + DB 개수 보너스
            avg_similarity = sum(data["similarity_scores"]) / len(data["similarity_scores"])
            final_score = data["combined_similarity"] + avg_similarity * 0.3 + db_count_bonus

            final_results.append({
                "source": source,
                "text": data["text"],
                "similarity": final_score,
                "db_sources": data["db_sources"],
                "db_count": len(data["db_sources"])
            })

        # 최종 점수로 정렬
        final_results.sort(key=lambda x: x["similarity"], reverse=True)

        # 상위 결과만 반환 (최대 5개)
        top_results = final_results[:5]

        logger.debug(f"앙상블 결과: {len(top_results)}개 (총 {len(final_results)}개 중)")
        for result in top_results:
            logger.debug(f"  - {result['source']}: {result['similarity']:.4f} (DB: {result['db_sources']})")

        return top_results

    def rerank_results(self, question, search_results, top_k=5):
        """
        Cross-Encoder를 사용한 고급 리랭킹

        질문과 각 문서 간의 관련성을 Cross-Encoder로 재평가하여
        더 정확한 순위를 매깁니다.

        Args:
            question (str): 사용자 질문
            search_results (list): 검색 결과 리스트
            top_k (int): 반환할 상위 결과 개수

        Returns:
            list: 리랭킹된 검색 결과

        작성자: theprismdata@gmail.com
        """
        if not search_results:
            return []

        # 리랭커가 없으면 원본 반환
        if reranker is None:
            logger.debug("리랭커 모델이 없어 원본 결과 반환")
            return search_results[:top_k]

        try:
            rerank_start = time.time()

            # 질문-문서 쌍 생성
            pairs = []
            for result in search_results:
                # 문서 텍스트를 512자로 제한 (Cross-Encoder 최대 길이)
                text = result['text'][:512] if len(result['text']) > 512 else result['text']
                pairs.append([question, text])

            # Cross-Encoder로 점수 계산 (배치 처리)
            rerank_scores = reranker.predict(pairs, batch_size=32, show_progress_bar=False)

            # 기존 점수와 리랭킹 점수 결합
            for i, result in enumerate(search_results):
                original_score = result['similarity']
                rerank_score = float(rerank_scores[i])

                # 가중 평균: 원본 점수 40% + 리랭킹 점수 60%
                combined_score = original_score * 0.4 + rerank_score * 0.6

                result['original_similarity'] = original_score
                result['rerank_score'] = rerank_score
                result['similarity'] = combined_score

            # 결합된 점수로 재정렬
            search_results.sort(key=lambda x: x['similarity'], reverse=True)

            rerank_time = time.time() - rerank_start
            logger.debug(f"리랭킹 완료: {len(search_results)}개 문서 처리 (소요시간: {rerank_time:.3f}초)")

            # 상위 결과 로깅
            for i, result in enumerate(search_results[:top_k]):
                logger.debug(f"  #{i+1} {result['source']}: "
                             f"원본={result['original_similarity']:.3f}, "
                             f"리랭크={result['rerank_score']:.3f}, "
                             f"최종={result['similarity']:.3f}")

            return search_results[:top_k]

        except Exception as e:
            logger.error(f"리랭킹 중 오류 발생: {str(e)} - 원본 결과 반환")
            return search_results[:top_k]

    def perform_vector_search(self):
        """벡터 검색 수행 (병렬 앙상블 방식으로 성능 최적화)

        성능 개선 사항:
        1. 임베딩 생성 병렬화 (기본/명사/미등록어 동시 생성)
        2. 벡터 DB 검색 병렬화 (OpenSearch/Qdrant 동시 검색)

        작성자: theprismdata@gmail.com
        """
        start_time = time.time()
        logger.debug("병렬 앙상블 벡터 검색 시작")

        # MeCab 비활성화로 기본 질문만 사용 - theprismdata@gmail.com
        # unknown_words = get_unknown_words_from_text(self.rqa.question, mecab_tagger)
        # logger.debug(f"미등록 단어: {unknown_words}")

        # 기본 질문 사용 (형태소 분석 없이)
        processed_query = self.rqa.question
        logger.debug(f"원본 질문: {self.rqa.question}")
        logger.debug("MeCab 비활성화 - 원본 질문 사용")

        # 기본 임베딩만 생성 (MeCab 비활성화로 단순화)
        # 작성자: theprismdata@gmail.com
        base_embedding = embedding_model.embed_query(processed_query)
        base_vector = np.array(base_embedding)

        # 가중치 결합 없이 기본 벡터만 사용
        combined_vector = base_vector / np.linalg.norm(base_vector)

        embedding_time = time.time() - start_time
        logger.debug(f"임베딩 생성 완료 (MeCab 비활성화 - 기본 벡터만 사용) (소요시간: {embedding_time:.3f}초)")

        # 병렬로 각 벡터 DB에서 검색 수행 (성능 개선)
        # 작성자: theprismdata@gmail.com
        # PGVector 사용 안 함 - OpenSearch, Qdrant만 사용

        def search_opensearch_wrapper():
            return self.search_opensearch(processed_query)

        def search_qdrant_wrapper():
            return self.search_qdrant(combined_vector.tolist())

        # ThreadPoolExecutor로 벡터 DB 검색 병렬 실행 (OpenSearch, Qdrant만)
        search_start_time = time.time()
        with ThreadPoolExecutor(max_workers=2) as executor:
            future_opensearch = executor.submit(search_opensearch_wrapper)
            future_qdrant = executor.submit(search_qdrant_wrapper)

            opensearch_results = future_opensearch.result()
            qdrant_results = future_qdrant.result()

        search_time = time.time() - search_start_time
        logger.debug(f"병렬 검색 완료: OpenSearch({len(opensearch_results)}개), Qdrant({len(qdrant_results)}개) (소요시간: {search_time:.3f}초)")

        total_time = time.time() - start_time
        logger.debug(f"전체 벡터 검색 소요시간: {total_time:.3f}초 (임베딩: {embedding_time:.3f}초, 검색: {search_time:.3f}초)")

        # 검색 결과 앙상블 (PGVector 제외)
        logger.debug("4. 검색 결과 앙상블 시작")
        ensemble_results = self.ensemble_search_results(
            opensearch_results, qdrant_results
        )

        # Cross-Encoder 리랭킹 적용 (앙상블 후, 필터링 전)
        # 작성자: theprismdata@gmail.com
        logger.debug("5. Cross-Encoder 리랭킹 시작")
        reranked_results = self.rerank_results(self.rqa.question, ensemble_results, top_k=10)

        # 키워드 기반 필터링 적용
        logger.debug("6. 키워드 기반 관련성 필터링 시작")
        filtered_results = self.filter_by_keywords(self.rqa.question, reranked_results)

        # 결과 처리
        self.rag_sources = []
        self.related_docs = []

        for result in filtered_results:
            if result["similarity"] > 0.45:  # 최종 유사도 임계값
                if result["source"] not in self.rag_sources:
                    self.rag_sources.append(result["source"])
                    self.related_docs.append(result["text"])
                    keyword_match = result.get('keyword_match_rate', 0)
                    logger.debug(f"선택된 문서: {result['source']}, 점수: {result['similarity']:.4f}, 키워드 매칭: {keyword_match:.2%}, DB: {result['db_sources']}")

        # RAG 신뢰도 계산
        if len(self.related_docs) > 0:
            # 앙상블 결과의 평균 점수 기반 신뢰도
            avg_score = sum(r["similarity"] for r in filtered_results[:len(self.related_docs)]) / len(self.related_docs)

            # 여러 DB에서 발견된 문서가 많을수록 신뢰도 증가
            multi_db_count = sum(1 for r in filtered_results[:len(self.related_docs)] if r.get("db_count", 1) > 1)
            multi_db_bonus = multi_db_count * 0.1

            # 키워드 매칭률 기반 신뢰도 보정
            avg_keyword_match = sum(r.get('keyword_match_rate', 0) for r in filtered_results[:len(self.related_docs)]) / len(self.related_docs)
            keyword_bonus = avg_keyword_match * 0.15

            self.rag_confidence = min(0.95, avg_score * 0.5 + 0.15 + multi_db_bonus + keyword_bonus)

            # 신뢰도가 너무 낮으면 검색 결과 제거
            # 작성자: theprismdata@gmail.com
            if self.rag_confidence < 0.4 or avg_keyword_match < 0.25:
                logger.warning(f"검색 결과 관련성 부족 (신뢰도: {self.rag_confidence:.2f}, 키워드 매칭: {avg_keyword_match:.2%}) - 검색 결과 제거")
                self.rag_sources = []
                self.related_docs = []
                self.rag_confidence = 0.1
        else:
            self.rag_confidence = 0.1

        # 관련성에 따른 신뢰도 조정
        self.adjust_confidence_by_relevance()

        logger.debug(f"순차 앙상블 검색 완료: 소스 {len(self.rag_sources)}개, 신뢰도 {self.rag_confidence:.2f}")

    def perform_external_search(self):
        """외부 검색 수행 (Agent)"""
        logger.debug("외부 검색(Agent) 시작")

        try:
            tool_results = process_tool_calls(self.rqa.question, self.user_code)

            # 결과 구조 변경에 따른 처리
            if isinstance(tool_results, dict):
                self.agent_search_results = tool_results.get("search_results", [])
                self.agent_file_results = tool_results.get("file_results", [])
            else:
                # 기존 형식 호환성 유지
                self.agent_search_results = tool_results
                self.agent_file_results = []

            logger.debug(f"외부 검색 결과: {len(self.agent_search_results)} 항목")
            logger.debug(f"파일 관련 결과: {len(self.agent_file_results)} 항목")

            # Agent 신뢰도 계산 (검색 결과 수와 관련성을 기반으로)
            if len(self.agent_search_results) > 0 or len(self.agent_file_results) > 0:
                # 검색 결과 개수와 질문의 시간적 특성에 따른 신뢰도 조정
                temporal_keywords = ["오늘", "최근", "지금", "현재", "이번"]
                has_temporal = any(kw in self.rqa.question for kw in temporal_keywords)

                if has_temporal:
                    self.agent_confidence = min(0.95, 0.7 + len(self.agent_search_results) * 0.05)
                else:
                    self.agent_confidence = min(0.85, 0.5 + len(self.agent_search_results) * 0.05)
            else:
                self.agent_confidence = 0.2  # 검색 결과가 없으면 낮은 신뢰도

            logger.debug(f"Agent 검색 완료: 결과 {len(self.agent_search_results)}개, 신뢰도 {self.agent_confidence:.2f}")
            return self.agent_search_results
        except Exception as e:
            logger.error(f"외부 검색 중 오류: {str(e)}")
            self.agent_confidence = 0.0
            return []

    def save_to_mongodb(self, user_sessions_coll, full_response, method="hybrid"):
        """MongoDB에 세션 및 대화 저장"""
        # 세션 저장
        session_doc = {
            'SessionId': self.session_id,
            'user_code': self.user_code,
            'chat': self.rqa.question
        }

        if self.rqa.isnewsession:
            user_sessions_coll.insert_one(session_doc)
        else:
            user_sessions_coll.update_one(
                {'SessionId': self.session_id, 'user_code': self.user_code},
                {'$set': {"chat": self.rqa.question}}
            )

        mongochat_history = MongoDBChatMessageHistory(
            session_id=self.session_id,
            connection_string=MONGO_CONN_STRING,
            database_name=CHAT_HISTORY_SOURCE_DB,
            collection_name=self.user_code,
        )

        # 하이브리드 모드에서는 RAG 소스와 Agent 검색 결과를 모두 저장
        history_manager.add_interaction(
            history=mongochat_history,
            question=self.rqa.question,
            answer=full_response,
            sources=self.rag_sources,
            search_results=self.agent_search_results,
        )

    def get_rag_prompt_template(self, llm_type):
        """RAG용 프롬프트 템플릿 반환"""
        if llm_type == "Claude":
            return ChatPromptTemplate.from_messages([
                ("system", "공공기관과 IT기업을 위한 전문 리서치 어시스턴트로서, 제공된 문서와 데이터를 기반으로 객관적이고 구조화된 보고서 형식의 답변을 작성합니다."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}"),
                ("human", "연관 정보: {context}")
            ])
        elif llm_type == "Gemma":
            return ChatPromptTemplate.from_messages([
                ("system", "다음 질문에 대해 제공된 정보를 바탕으로 답변해주세요."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}\n\n참고 정보: {context}")
            ])
        else:  # OpenAI, Ollama 등
            return ChatPromptTemplate.from_messages([
                ("system", "전문 리서치 어시스턴트입니다."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "{input}"),
                ("human", "연관 정보: {context}")
            ])

    def get_agent_prompt_template(self, llm_type):
        """Agent(외부 검색)용 프롬프트 템플릿 반환"""
        if llm_type == "Claude":
            return ChatPromptTemplate.from_messages([
                ("system", "공공기관과 IT기업을 위한 전문 리서치 어시스턴트로서, 최신 정보와 데이터를 검색하여 객관적이고 정확한 답변을 제공합니다."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}"),
                ("human", "검색 결과: {search_results}")
            ])
        elif llm_type == "Gemma":
            return ChatPromptTemplate.from_messages([
                ("system", "최신 정보를 검색하여 답변하는 리서치 어시스턴트입니다."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}\n\n검색 정보: {search_results}")
            ])
        else:
            return ChatPromptTemplate.from_messages([
                ("system", "최신 정보를 검색하여 답변하는 리서치 어시스턴트입니다."),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "{input}"),
                ("human", "검색 결과: {search_results}")
            ])

    def get_hybrid_prompt_template(self, llm_type):
        """하이브리드(RAG + Agent) 프롬프트 템플릿 반환"""
        if llm_type == "Claude":
            return ChatPromptTemplate.from_messages([
                ("system", """공공기관과 IT기업을 위한 전문 리서치 어시스턴트로서, 내부 문서와 최신 외부 검색 결과를 함께 활용하여
                종합적이고 정확한 답변을 제공합니다. 내부 문서 정보와 외부 검색 정보를 모두 참고하되, 정보의 출처를 명확히 구분하여 제시합니다."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}"),
                ("human", "내부 문서 정보: {context}"),
                ("human", "외부 검색 결과: {search_results}")
            ])
        elif llm_type == "Gemma":
            return ChatPromptTemplate.from_messages([
                ("system", """내부 문서 정보와 외부 검색 결과를 모두 활용하여 종합적인 답변을 제공하는 리서치 어시스턴트입니다.
                두 정보 소스를 적절히 조합하여 완성도 높은 답변을 작성하세요."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "질문: {input}\n\n내부 문서 정보: {context}\n\n외부 검색 결과: {search_results}")
            ])
        else:
            return ChatPromptTemplate.from_messages([
                ("system", """내부 문서와 외부 검색 결과를 모두 활용하여 종합적인 답변을 제공하는 리서치 어시스턴트입니다.
                두 정보 소스를 적절히 조합하고, 필요시 정보의 출처를 명시해 주세요."""),
                ("system", "이전 대화 내용:\n{history}"),
                ("human", "{input}"),
                ("human", "내부 문서 정보: {context}"),
                ("human", "외부 검색 결과: {search_results}")
            ])

    def _format_search_results(self, search_results):
        """검색 결과를 프롬프트용으로 포맷팅"""
        if not search_results:
            return "검색 결과가 없습니다."

        formatted = "다음은 질문과 관련된 검색 결과입니다:\n\n"

        for idx, result in enumerate(search_results[:5], 1):  # 최대 5개까지만 포함
            formatted += f"[검색 결과 {idx}]\n"

            if "title" in result:
                formatted += f"제목: {result['title']}\n"

            if "content" in result:
                content = result["content"]
                # 너무 길면 잘라내기
                if len(content) > 300:
                    content = content[:300] + "..."
                formatted += f"내용: {content}\n"

            if "url" in result:
                formatted += f"출처: {result['url']}\n"

            formatted += "\n"

        return formatted

    def generate_rag_response(self, selected_llm, llm_type, conversation_history):
        """RAG 기반 응답 생성"""
        logger.debug("RAG 기반 응답 생성 시작")

        # 기술적 내용(코드, SQL, Docker 등) 감지
        is_technical = False
        tech_keywords = ["코드", "프로그래밍", "sql", "쿼리", "docker", "langgraph",
                         "함수", "클래스", "알고리즘", "python", "javascript", "java"]

        # 간단한 키워드 기반 감지
        if any(keyword in self.rqa.question.lower() for keyword in tech_keywords):
            is_technical = True
            logger.debug("기술적 내용 키워드 감지됨")

        # 코드 예제 요청 감지
        if "예제" in self.rqa.question and any(tech in self.rqa.question.lower() for tech in tech_keywords):
            is_technical = True
            logger.debug("코드 예제 요청 감지됨")

        # 기술적 내용이면 Claude로 변경
        if is_technical and llm_type != "Claude":
            claude_llm = self.llm_selector.models.get('Claude')
            if claude_llm:
                selected_llm = claude_llm
                llm_type = "Claude"
                logger.debug("기술적 내용 감지: Claude 모델로 전환")

        if self.related_docs:
            search_text = " ".join(self.related_docs)

            # 프롬프트 선택 (기술적 내용과 비기술적 내용 구분)
            if is_technical:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", """기술 문서와 코드를 다루는 전문 어시스턴트입니다.
                    코드, 프로그래밍 예제, SQL, Docker 등의 기술적 내용은 절대 요약하지 않고
                    전체 내용을 그대로 제공합니다. 모든 코드는 완전한 형태로 보존하며,
                    주석과 들여쓰기도 유지합니다. 예제 코드는 실행 가능한 완전한 형태로 제공합니다."""),
                    ("system", "이전 대화 내용:\n{history}"),
                    ("human", "{input}"),
                    ("human", "참고 정보: {context}")
                ])
            else:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "전문 리서치 어시스턴트입니다."),
                    ("system", "이전 대화 내용:\n{history}"),
                    ("human", "{input}"),
                    ("human", "참고 정보: {context}")
                ])

            try:
                messages = prompt.format_messages(
                    input=self.rqa.question,
                    context=search_text,
                    history=conversation_history
                )
                response = selected_llm.invoke(messages)

                if hasattr(response, 'content'):
                    return response.content
                else:
                    return str(response)
            except Exception as e:
                logger.error(f"RAG 응답 생성 중 오류: {str(e)}")
                return "내부 문서 기반 응답 생성 중 오류가 발생했습니다."
        else:
            # 관련 문서가 없을 때의 프롬프트
            if is_technical:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", """기술 문서와 코드를 다루는 전문 어시스턴트입니다.
                    코드 예제 요청 시 완전하고 실행 가능한 코드를 제공합니다.
                    프로그래밍, SQL, Docker 등의 예제는 절대 요약하지 않고 완전한 형태로 제공합니다.
                    모든 코드는 실행 가능하도록 필요한 import 문과 함께 제공합니다."""),
                    ("system", "이전 대화 내용:\n{history}"),
                    ("human", "{question}")
                ])
            else:
                prompt = ChatPromptTemplate.from_messages([
                    ("system", "내부 데이터 기반 리서치 어시스턴트입니다."),
                    ("system", "이전 대화 내용:\n{history}"),
                    ("human", "{question}")
                ])

            try:
                messages = prompt.format_messages(
                    question=self.rqa.question,
                    history=conversation_history
                )
                response = selected_llm.invoke(messages)

                if hasattr(response, 'content'):
                    return response.content
                else:
                    return str(response)
            except Exception as e:
                logger.error(f"RAG 응답 생성 중 오류: {str(e)}")
                return "내부 문서 기반 응답 생성 중 오류가 발생했습니다."

    # def generate_hybrid_response(self, selected_llm, llm_type, conversation_history):
    #     """하이브리드(RAG + Agent) 응답 생성"""
    #     logger.debug("하이브리드 응답 생성 시작")

    #     # 기술적 내용 감지
    #     is_technical = self._is_technical_content(self.rqa.question)

    #     # 기술적 내용이면 Claude로 변경 시도
    #     if is_technical and llm_type != "Claude":
    #         logger.debug("기술적 내용 감지: Claude 모델로 전환 시도")
    #         claude_llm = self.llm_selector.models.get('Claude')
    #         if claude_llm:
    #             selected_llm = claude_llm
    #             llm_type = "Claude"
    #             logger.debug("Claude 모델로 전환 완료")

    #     if not self.related_docs and not self.agent_search_results:
    #         # 둘 다 결과가 없는 경우 기본 응답
    #         prompt = ChatPromptTemplate.from_messages([
    #             ("system", "전문 리서치 어시스턴트입니다."),
    #             ("system", "이전 대화 내용:\n{history}"),
    #             ("human", "{question}")
    #         ])

    #         try:
    #             messages = prompt.format_messages(
    #                 question=self.rqa.question,
    #                 history=conversation_history
    #             )
    #             response = selected_llm.invoke(messages)

    #             if hasattr(response, 'content'):
    #                 return response.content
    #             else:
    #                 return str(response)
    #         except Exception as e:
    #             logger.error(f"기본 응답 생성 중 오류: {str(e)}")
    #             return "질문에 대한 관련 정보를 찾을 수 없습니다. 다른 질문을 해보세요."

    #     # 내부 문서와 외부 검색 결과 포맷팅
    #     context = " ".join(self.related_docs) if self.related_docs else "관련 내부 문서가 없습니다."
    #     formatted_search_results = self._format_search_results(self.agent_search_results)

    #     # 기술적 내용이면 특별 프롬프트 사용, 아니면 일반 프롬프트 사용
    #     if is_technical:
    #         prompt = self.get_technical_prompt_template(llm_type)
    #         logger.debug("기술적 내용 전용 프롬프트 사용")
    #     else:
    #         prompt = self.get_hybrid_prompt_template(llm_type)

    #     try:
    #         messages = prompt.format_messages(
    #             input=self.rqa.question,
    #             context=context,
    #             search_results=formatted_search_results,
    #             history=conversation_history
    #         )
    #         response = selected_llm.invoke(messages)

    #         if hasattr(response, 'content'):
    #             return response.content
    #         else:
    #             return str(response)
    #     except Exception as e:
    #         logger.error(f"하이브리드 응답 생성 중 오류: {str(e)}")
    #         return "종합적인 응답 생성 중 오류가 발생했습니다."

    def cleanup(self):
        """리소스 정리"""
        if self.mongo_client:
            self.mongo_client.close()

    def execute_searches(self):
        """RAG와 Agent 검색을 순차적으로 실행"""
        # 1. 내부 벡터 검색 실행
        self.perform_vector_search()

        # 2. 외부 검색 실행
        self.perform_external_search()

        logger.debug(f"검색 완료 - RAG 신뢰도: {self.rag_confidence:.2f}, 소스 수: {len(self.rag_sources)}")
        logger.debug(f"검색 완료 - Agent 신뢰도: {self.agent_confidence:.2f}, 검색 결과 수: {len(self.agent_search_results)}")

    def generate_responses(self, selected_llm, llm_type, conversation_history):
        """RAG와 Agent 응답을 순차적으로 생성"""
        # 1. RAG 응답 생성
        if self.rag_confidence > 0.3:  # 신뢰도가 일정 수준 이상일 때만 생성
            self.rag_response = self.generate_rag_response(selected_llm, llm_type, conversation_history)
            logger.debug("RAG 응답 생성 완료")
        else:
            self.rag_response = ""
            logger.debug("RAG 신뢰도가 낮아 응답 생성 건너뜀")

    def decide_best_response(self):
        """최적의 응답 방식 결정"""
        # 기본은 하이브리드
        response_mode = "hybrid"

        # 내부 문서 결과가 충분하고 외부 검색 결과가 없거나 적은 경우
        if len(self.rag_sources) >= 3 and len(self.agent_search_results) <= 1:
            if self.rag_confidence > 0.7:
                response_mode = "rag"
                logger.debug("내부 문서 결과가 충분하여 RAG 방식 선택")

        # 외부 검색 결과가 풍부하고 내부 문서 결과가 없거나 적은 경우
        elif len(self.agent_search_results) >= 3 and len(self.rag_sources) <= 1:
            if self.agent_confidence > 0.7:
                response_mode = "agent"
                logger.debug("외부 검색 결과가 풍부하여 Agent 방식 선택")

        # 두 결과 모두 충분히 좋은 경우 하이브리드 유지
        if self.rag_confidence > 0.6 and self.agent_confidence > 0.6:
            response_mode = "hybrid"
            logger.debug("RAG와 Agent 모두 신뢰도가 충분히 높아 하이브리드 방식 유지")

        logger.debug(f"최종 선택된 응답 방식: {response_mode}")
        return response_mode

    def generate_low_confidence_notice(self):
        """
        낮은 신뢰도 안내 메시지 생성
        작성자: theprismdata@gmail.com
        """
        if len(self.related_docs) == 0 and len(self.agent_search_results) > 0:
            return "\n⚠️ **안내**: 내부 문서에서 관련 정보를 찾지 못했습니다. 외부 검색 결과로 답변합니다.\n\n"
        elif len(self.related_docs) == 0 and len(self.agent_search_results) == 0:
            return "\n⚠️ **안내**: 관련 정보를 찾지 못했습니다. 일반적인 지식을 바탕으로 답변합니다.\n\n"
        return ""

    def get_file_by_name(self, filename: str, files: list = None) -> dict:
        """
        파일명으로 파일 정보를 가져옵니다.

        Args:
            filename (str): 파일명
            files (list, optional): 파일 목록(없으면 새로 조회)

        Returns:
            dict: 파일 정보 또는 None
        """
        if files is None:
            files = self.get_user_files()

        for file in files:
            if file["filename"] == filename:
                return file
        return None

    def _get_file_emoji(self, filename):
        """파일 유형에 따른 이모지 선택"""
        if '.' not in filename:
            return "📄"

        ext = filename.split('.')[-1].lower()

        if ext in ['pdf']:
            return "📕"
        elif ext in ['doc', 'docx']:
            return "📝"
        elif ext in ['xls', 'xlsx', 'csv']:
            return "📊"
        elif ext in ['ppt', 'pptx']:
            return "📊"
        elif ext in ['txt']:
            return "📄"
        elif ext in ['jpg', 'jpeg', 'png', 'gif', 'bmp']:
            return "🖼️"
        elif ext in ['mp3', 'wav', 'ogg']:
            return "🎵"
        elif ext in ['mp4', 'avi', 'mov', 'wmv']:
            return "🎬"
        elif ext in ['zip', 'rar', '7z']:
            return "🗜️"
        else:
            return "📁"


    def _get_file_type(self, filename):
        """파일 유형 이름 반환"""
        if '.' not in filename:
            return "일반 파일"

        ext = filename.split('.')[-1].lower()

        types = {
            'pdf': 'PDF 문서',
            'doc': 'Word 문서',
            'docx': 'Word 문서',
            'xls': 'Excel 스프레드시트',
            'xlsx': 'Excel 스프레드시트',
            'csv': 'CSV 데이터',
            'ppt': 'PowerPoint 프레젠테이션',
            'pptx': 'PowerPoint 프레젠테이션',
            'txt': '텍스트 파일',
            'jpg': '이미지 파일',
            'jpeg': '이미지 파일',
            'png': '이미지 파일',
            'gif': '이미지 파일',
            'mp3': '오디오 파일',
            'wav': '오디오 파일',
            'mp4': '비디오 파일',
            'avi': '비디오 파일',
            'zip': '압축 파일',
            'rar': '압축 파일'
        }

        return types.get(ext, f"{ext.upper()} 파일")

    def _estimate_remaining_time(self, file_info):
        """남은 처리 시간 예상"""
        extract_rate = file_info.get("extract_page_rate", 0) or 0
        embedding_rate = file_info.get("embedding_rate", 0) or 0

        # 간단한 예측 로직
        if extract_rate < 50:
            return "예상 완료 시간은 5-10분 이내입니다."
        elif extract_rate >= 50 and embedding_rate < 30:
            return "잠시 후 완료될 예정입니다 (약 3-5분)."
        elif embedding_rate >= 30 and embedding_rate < 70:
            return "곧 완료될 예정입니다 (약 1-3분)."
        else:
            return "거의 완료 단계입니다 (1분 이내)."


    def _generate_progress_bar(self, percentage, length=10):
        """
        퍼센트 기반의 진행률 바 생성

        Args:
            percentage: 진행률 (0-100)
            length: 진행률 바의 길이(문자 수)

        Returns:
            str: 진행률 바 문자열
        """
        filled = int((percentage / 100) * length)
        empty = length - filled
        return '█' * filled + '░' * empty


    def generate_specific_file_response(self, file_info, request_type):
        """특정 파일 정보 응답 생성 (마크다운 형식)"""

        file_name = file_info['filename']
        file_emoji = self._get_file_emoji(file_name)  # 파일 타입에 따른 이모지 선택

        if request_type == "요약":
            # 파일 요약 정보 제공
            if file_info["summary"]:
                response = f"# {file_emoji} {file_name} - 요약 정보\n\n"
                response += f"{file_info['summary']}\n\n"
                response += f"> 이 요약은 AI가 자동으로 생성한 것으로, 원본 내용과 차이가 있을 수 있습니다."
            else:
                response = f"# {file_emoji} {file_name}\n\n"
                response += "⚠️ 죄송합니다. 이 파일의 요약 정보가 아직 준비되지 않았습니다.\n\n"

                # 처리 상태에 따른 안내 메시지
                if file_info["status"] != "done" and file_info["status"] != "complete":
                    response += "파일 처리가 아직 완료되지 않았습니다. 잠시 후 다시 시도해 주세요."
                else:
                    response += "파일 요약 생성에 문제가 발생했습니다. 다른 질문을 해보세요."

        elif request_type == "내용":
            # 파일 내용 관련 응답
            response = f"# {file_emoji} {file_name} - 내용 안내\n\n"
            response += "파일 내용에 대해 구체적인 질문을 해주시면 관련 정보를 찾아 답변해 드립니다.\n\n"
            response += "## 질문 예시:\n\n"

            # 파일 확장자에 따라 적절한 질문 예시 제공
            file_ext = file_name.split('.')[-1].lower() if '.' in file_name else ''

            if file_ext in ['pdf', 'docx', 'doc', 'txt']:
                response += "- 이 문서에서 가장 중요한 내용은 무엇인가요?\n"
                response += "- 이 문서에 A와 B에 대한 설명이 있나요?\n"
                response += "- 이 문서의 핵심 주장은 무엇인가요?\n"
            elif file_ext in ['xlsx', 'xls', 'csv']:
                response += "- 이 데이터의 평균 수치는 얼마인가요?\n"
                response += "- 가장 높은 값을 가진 항목은 무엇인가요?\n"
                response += "- 2023년과 2024년의 데이터를 비교해 주세요.\n"
            else:
                response += "- 이 파일에서 주요 내용은 무엇인가요?\n"
                response += "- A에 대한 정보가 있나요?\n"
                response += "- 이 파일에서 가장 중요한 부분을 알려주세요.\n"

        elif request_type == "상태":
            # 파일 처리 상태 정보
            status_msg = "✅ 처리 완료" if file_info["status"] == "done" or file_info["status"] == "complete" else "⏳ 처리 중"

            response = f"# {file_emoji} {file_name} - 처리 상태\n\n"
            response += f"**현재 상태**: {status_msg}\n\n"

            if file_info["extract_page_rate"] is not None:
                extract_rate = file_info["extract_page_rate"]
                progress_bar = self._generate_progress_bar(extract_rate)
                response += f"## 텍스트 추출\n"
                response += f"{progress_bar} **{extract_rate}%**\n\n"

            if file_info["embedding_rate"] is not None:
                embedding_rate = file_info["embedding_rate"]
                progress_bar = self._generate_progress_bar(embedding_rate)
                response += f"## 임베딩 진행률\n"
                response += f"{progress_bar} **{embedding_rate}%**\n\n"

            # 상태에 따른 메시지
            if file_info["status"] == "done" or file_info["status"] == "complete":
                response += "✨ **파일 처리가 완료되었습니다**. 이 파일에 대한 질문을 하실 수 있습니다.\n"
            else:
                remaining_time = self._estimate_remaining_time(file_info)
                response += f"⏱️ **파일 처리가 진행 중입니다**. {remaining_time}\n"
                response += "> 처리가 완료되면 파일 내용에 대한 질문에 더 정확히 답변할 수 있습니다.\n"

        else:  # 기타 정보
            # 파일 일반 정보
            file_size = self.format_file_size(file_info["filesize"])
            status_msg = "✅ 처리 완료" if file_info["status"] == "done" or file_info["status"] == "complete" else "⏳ 처리 중"

            response = f"# {file_emoji} {file_name}\n\n"
            response += f"## 기본 정보\n\n"
            response += f"- **파일 유형**: {self._get_file_type(file_name)}\n"
            response += f"- **상태**: {status_msg}\n"
            response += f"- **크기**: {file_size}\n"
            response += f"- **업로드 일시**: {file_info['uploaded_formatted']}\n\n"

            if file_info["extract_page_rate"] is not None or file_info["embedding_rate"] is not None:
                response += "## 처리 상태\n\n"

                if file_info["extract_page_rate"] is not None:
                    extract_rate = file_info["extract_page_rate"]
                    progress_bar = self._generate_progress_bar(extract_rate)
                    response += f"- **추출 진행률**: {progress_bar} {extract_rate}%\n"

                if file_info["embedding_rate"] is not None:
                    embedding_rate = file_info["embedding_rate"]
                    progress_bar = self._generate_progress_bar(embedding_rate)
                    response += f"- **임베딩 진행률**: {progress_bar} {embedding_rate}%\n\n"

            if file_info["summary"]:
                response += "## 요약 정보\n\n"
                response += f"{file_info['summary']}\n\n"
                response += "> 이 요약은 AI가 자동으로 생성한 것으로, 원본 내용과 차이가 있을 수 있습니다.\n"

            response += "\n## 활용 방법\n\n"
            response += "이 파일에 대해 다음과 같은 정보를 요청할 수 있습니다:\n"
            response += "- '요약': 파일 내용의 요약 정보\n"
            response += "- '내용': 파일의 특정 정보 검색 안내\n"
            response += "- '상태': 파일 처리 진행 상황\n"

        return response

    def generate_file_list_response(self, files):
        """파일 목록 응답 생성"""
        if not files:
            return "현재 등록된 파일이 없습니다. 파일을 업로드하면 분석에 활용할 수 있습니다."

        response = f"# 파일 목록\n\n현재 **{len(files)}개**의 파일이 등록되어 있습니다:\n\n"

        for idx, file in enumerate(files, 1):
            status_msg = "✅ 처리 완료" if file["status"] == "complete" else "⏳ 처리 중"
            file_size = self.format_file_size(file["filesize"])

            response += f"## {idx}. {file['filename']}\n\n"
            response += f"- **상태**: {status_msg}\n"
            response += f"- **크기**: {file_size}\n"
            response += f"- **업로드 일시**: {file['uploaded_formatted']}\n"

            if file["summary"]:
                # 요약 정보가 너무 길면 잘라서 표시
                summary = file["summary"]
                if len(summary) > 100:
                    summary = summary[:100] + "..."
                response += f"- **요약**: {summary}\n"

            # 파일 처리 진행률 표시
            if file["extract_page_rate"] is not None:
                extract_rate = file["extract_page_rate"]
                # 진행률 바 생성 (10 단계)
                progress_bar = self._generate_progress_bar(extract_rate)
                response += f"- **추출 진행률**: {progress_bar} {extract_rate}%\n"

            if file["embedding_rate"] is not None:
                embedding_rate = file["embedding_rate"]
                # 진행률 바 생성 (10 단계)
                progress_bar = self._generate_progress_bar(embedding_rate)
                response += f"- **임베딩 진행률**: {progress_bar} {embedding_rate}%\n"

            if idx < len(files):
                response += "\n---\n\n"

        response += "\n\n> **안내**: 특정 파일에 대해 더 알고 싶으시면 파일명을 언급해 주세요."
        return response


    def generate(self):
        """하이브리드 응답 스트림 생성"""
        try:
            # 사용자 검증
            if not self.initialize():
                yield json.dumps({"error": "사용자 검증 실패", "type": "error"}, ensure_ascii=False) + "\n"
                return

            # MongoDB 설정
            llm_chat_history_db, user_sessions_coll = self.setup_mongodb()

            # 세션 ID 전송
            yield json.dumps({"session_id": self.session_id, "type": "session"}, ensure_ascii=False) + "\n"

            # 대화 기록 가져오기
            mongochat_history = MongoDBChatMessageHistory(
                session_id=self.session_id,
                connection_string=MONGO_CONN_STRING,
                database_name=CHAT_HISTORY_SOURCE_DB,
                collection_name=self.user_code,
            )

            # 이전 대화 내용 가져오기
            recent_messages = history_manager.get_recent_messages(mongochat_history)
            conversation_history = history_manager.format_history_for_prompt(recent_messages)

            # LLM 선택 및 정보 가져오기
            selected_llm = llm_selector.select_llm(self.rqa.question)
            llm_type = llm_selector.get_llm_info(selected_llm)
            logger.debug(f"선택된 LLM: {llm_type}")

            # 하이브리드 모드 시작 메시지
            yield json.dumps({
                "content": "🔄 정보를 수집 중입니다...\n",
                "type": "chunk",
                "method": "hybrid"
            }, ensure_ascii=False) + "\n"

            # 1단계: RAG와 Agent 검색을 순차적으로 실행 (모든 경우에 수행)
            self.execute_searches()

            # 낮은 신뢰도 안내 메시지 생성
            low_confidence_notice = self.generate_low_confidence_notice()
            if low_confidence_notice:
                yield json.dumps({
                    "content": low_confidence_notice,
                    "type": "chunk",
                    "method": "notice"
                }, ensure_ascii=False) + "\n"

            # 검색 소스 메타데이터 전송
            formatted_rag_sources = []
            for i, source in enumerate(self.rag_sources):
                text_content = self.related_docs[i] if i < len(self.related_docs) else ""
                formatted_rag_sources.append({
                    "source": source,
                    "text": text_content
                })

            yield json.dumps({
                "sources": formatted_rag_sources,
                "search_results": self.agent_search_results,
                "type": "metadata"
            }, ensure_ascii=False) + "\n"

            # 일반 질문에 대한 처리 - 기존 코드대로 진행
            # 최적의 응답 방식 결정
            response_mode = self.decide_best_response()

            # 결정된 방식에 따라 응답 생성
            full_response = ""

            if response_mode == "rag":
                # RAG 방식으로 스트리밍
                if self.related_docs:
                    search_text = " ".join(self.related_docs)
                    prompt = self.get_rag_prompt_template(llm_type)

                    # 방식 알림
                    yield json.dumps({
                        "content": "💡 내부 문서를 기반으로 답변합니다...\n\n",
                        "type": "chunk",
                        "method": "rag"
                    }, ensure_ascii=False) + "\n"

                    # 응답 스트리밍
                    messages = prompt.format_messages(
                            input=self.rqa.question,
                            context=search_text,
                            history=conversation_history
                    )
                    for chunk in selected_llm.stream(messages):
                        content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                        full_response += content
                        yield json.dumps({"content": content, "type": "chunk", "method": "rag"}, ensure_ascii=False) + "\n"
                else:
                    # 관련 문서가 없는 경우 간단한 프롬프트 사용
                    prompt = ChatPromptTemplate.from_messages([
                        ("system", "내부 데이터 기반 리서치 어시스턴트입니다."),
                        ("system", "이전 대화 내용:\n{history}"),
                        ("human", "{question}")
                    ])

                    messages = prompt.format_messages(
                            question=self.rqa.question,
                            history=conversation_history
                    )
                    for chunk in selected_llm.stream(messages):
                        content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                        full_response += content
                        yield json.dumps({"content": content, "type": "chunk", "method": "rag"}, ensure_ascii=False) + "\n"

                # MongoDB에 RAG 응답 저장
                self.save_to_mongodb(user_sessions_coll, full_response, "rag")

            elif response_mode == "agent":
                # Agent 방식으로 스트리밍
                formatted_search_results = self._format_search_results(self.agent_search_results)

                # 파일 결과 처리
                file_response = ""
                if self.agent_file_results:
                    for file_result in self.agent_file_results:
                        if file_result["type"] == "file_detection":
                            detection_data = file_result["data"]
                            if detection_data.get("is_file_related", False):
                                if detection_data.get("request_type") == "file_list":
                                    user_files = self.get_user_files()
                                    file_response = self.generate_file_list_response(user_files)
                                elif detection_data.get("request_type") == "specific_file":
                                    file_name = detection_data.get("file_name", "")
                                    file_request_type = detection_data.get("file_request_type", "정보")
                                    file_info = self.get_file_by_name(file_name)
                                    if file_info:
                                        file_response = self.generate_specific_file_response(file_info, file_request_type)

                # 파일 응답이 있으면 먼저 전송
                if file_response:
                    yield json.dumps({
                        "content": file_response,
                        "type": "chunk",
                        "method": "agent"
                    }, ensure_ascii=False) + "\n"
                    full_response += file_response

                prompt = self.get_agent_prompt_template(llm_type)

                # 방식 알림
                yield json.dumps({
                    "content": "🔍 외부 검색 결과를 기반으로 답변합니다...\n\n",
                    "type": "chunk",
                    "method": "agent"
                }, ensure_ascii=False) + "\n"

                # 응답 스트리밍
                for chunk in selected_llm.stream(prompt.format(
                        input=self.rqa.question,
                        search_results=formatted_search_results,
                        history=conversation_history
                )):
                    content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                    full_response += content
                    yield json.dumps({"content": content, "type": "chunk", "method": "agent"}, ensure_ascii=False) + "\n"

                # MongoDB에 Agent 응답 저장
                self.save_to_mongodb(user_sessions_coll, full_response, "agent")

            else:  # 하이브리드
                # 하이브리드 방식으로 스트리밍
                context = " ".join(self.related_docs) if self.related_docs else "관련 내부 문서가 없습니다."
                formatted_search_results = self._format_search_results(self.agent_search_results)
                prompt = self.get_hybrid_prompt_template(llm_type)

                # 방식 알림
                yield json.dumps({
                    "content": "🔄 내부 문서와 외부 검색 결과를 모두 활용하여 답변합니다...\n\n",
                    "type": "chunk",
                    "method": "hybrid"
                }, ensure_ascii=False) + "\n"

                response = ""
                try:
                    for chunk in selected_llm.stream(prompt.format(
                            input=self.rqa.question,
                            context=context,
                            search_results=formatted_search_results,
                            history=conversation_history
                    )):
                        content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                        full_response += content
                        yield json.dumps({"content": content, "type": "chunk", "method": "hybrid"}, ensure_ascii=False) + "\n"
                except Exception as e:
                    error_str = str(e)
                    logger.error(f"LLM 호출 중 오류: {error_str}")
                    
                    # OpenAI API 할당량 초과 또는 기타 오류 감지
                    # 작성자: theprismdata@gmail.com
                    is_openai_error = (
                        'insufficient_quota' in error_str or
                        'Error code: 429' in error_str or
                        'quota' in error_str.lower() or
                        'exceeded' in error_str.lower()
                    )
                    
                    # OpenAI 오류이고 Google 모델이 있으면 자동 전환
                    if is_openai_error:
                        fallback_llm = self.llm_selector.get_fallback_llm(selected_llm)
                        if fallback_llm and fallback_llm != selected_llm:
                            logger.info(f"Google 모델로 자동 전환하여 재시도합니다.")
                            yield json.dumps({
                                "content": "⚠️ OpenAI API 할당량 초과로 Google 모델로 전환합니다...\n\n",
                                "type": "chunk",
                                "method": "hybrid"
                            }, ensure_ascii=False) + "\n"
                            
                            try:
                                for chunk in fallback_llm.stream(prompt.format(
                                        input=self.rqa.question,
                                        context=context,
                                        search_results=formatted_search_results,
                                        history=conversation_history
                                )):
                                    content = chunk.content if hasattr(chunk, 'content') else str(chunk)
                                    full_response += content
                                    yield json.dumps({"content": content, "type": "chunk", "method": "hybrid"}, ensure_ascii=False) + "\n"
                            except Exception as e2:
                                logger.error(f"Fallback LLM 호출 중 오류: {str(e2)}")
                                response = "하이브리드 응답 생성 중 오류가 발생했습니다."
                        else:
                            response = "하이브리드 응답 생성 중 오류가 발생했습니다."
                    else:
                        response = "하이브리드 응답 생성 중 오류가 발생했습니다."
                # MongoDB에 하이브리드 응답 저장
                self.save_to_mongodb(user_sessions_coll, full_response, "hybrid")

            # 완료 시그널
            yield json.dumps({"type": "done"}, ensure_ascii=False) + "\n"

        except Exception as e:
            logger.error(f"하이브리드 응답 생성 중 오류: {str(e)}")
            yield json.dumps({"error": str(e), "type": "error"}, ensure_ascii=False) + "\n"

        finally:
            self.cleanup()

    def format_file_size(self, size_in_bytes):
        """파일 크기를 읽기 쉬운 형식으로 변환"""
        if not size_in_bytes:
            return "크기 정보 없음"

        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_in_bytes < 1024.0:
                return f"{size_in_bytes:.2f} {unit}"
            size_in_bytes /= 1024.0
        return f"{size_in_bytes:.2f} TB"

@app.post("/chatapi/rqa_stream/",
          summary="스트리밍 RAG QnA 기능",
          description="스트리밍 방식으로 답변을 제공합니다.",
          response_description="스트리밍 텍스트 응답")
def rpa_stream(rqa: ChatRQA, token_data: dict = Depends(verify_token)):
    """
    스트리밍 RAG QnA 기능
    email : 접속한 사용자 email <br>
    question: 데이터베이스 내용에 기반한 질문 <br>
    session_id : 대화 History id <br>
    isnewsession : 새로운 대화일 경우 : true로 설정 session_id는 무시됨 <br>
    false로 설정시 session_id 필수 기입 <br>
    """

    # 질문 분석 로깅
    logger.info(f"질문 수신: {rqa.question[:100]}{'...' if len(rqa.question) > 100 else ''}")

    # 하이브리드 ResponseStreamer 생성
    streamer = HybridResponseStreamer(rqa, token_data)

    return StreamingResponse(streamer.generate(), media_type="text/event-stream")


def process_tool_calls(question, user_code=None):
    """도구 호출 처리 로직"""
    try:
        logger.debug(f"Question for search: {question}")
        tool_call_results = searchchain_tools.invoke(question)
        logger.debug(f"Tool call results: {tool_call_results}")

        search_results = []
        file_results = []

        if tool_call_results:
            for result in tool_call_results:
                if isinstance(result, dict) and "args" in result:
                    tool_name = result.get("name", "")
                    tool_args = result.get("args", {})

                    # 파일 관련 Tool 처리
                    if tool_name == "detect_file_request" and user_code:
                        file_detection = detect_file_request(question, user_code)
                        file_results.append({
                            "type": "file_detection",
                            "data": json.loads(file_detection)
                        })
                    elif tool_name == "get_user_file_list" and user_code:
                        file_list = get_user_file_list(user_code)
                        file_results.append({
                            "type": "file_list",
                            "data": json.loads(file_list)
                        })
                    elif tool_name == "get_specific_file_info" and user_code and "filename" in tool_args:
                        file_info = get_specific_file_info(user_code, tool_args["filename"])
                        file_results.append({
                            "type": "file_info",
                            "data": json.loads(file_info)
                        })
                    else:
                        # 기존 검색 Tool 처리
                        # Tavily 검색
                        tavily_results = web_search(tool_args.get("query", ""))
                        # Serper 검색
                        serper_results = serper_search(tool_args.get("query", ""))

                    try:
                        # Tavily 결과 처리
                        parsed_tavily = json.loads(tavily_results)
                        for item in parsed_tavily:
                            search_results.append({
                                "title": item.get("content", ""),
                                # "content": item.get("content", ""),
                                "url": item.get("url", ""),
                                "source": "Tavily"
                            })

                        # Serper 결과 처리
                        parsed_serper = json.loads(serper_results)
                        for item in parsed_serper:
                            search_results.append({
                                "title": item.get("title", ""),
                                "content": item.get("content", ""),
                                "url": item.get("url", ""),
                                "source": "Serper"
                            })
                    except json.JSONDecodeError as e:
                        logger.error(f"Error parsing search results: {str(e)}")

        logger.debug(f"Processed search results: {search_results}")
        logger.debug(f"Processed file results: {file_results}")
        return {
            "search_results": search_results,
            "file_results": file_results
        }

    except Exception as e:
        logger.error(f"Search processing error: {str(e)}")
        return {
            "search_results": [],
            "file_results": []
        }


def send_json_post_qeury(url_path, method, body: dict):
    url = f"{url_path}/{method}"
    headers = {'Content-Type': 'application/json', 'charset': 'UTF-8', 'Accept': '*/*'}

    try:
        response = requests.post(url, headers=headers, data=json.dumps(body, ensure_ascii=False, indent="\t"))
        if response.status_code == 200:
            rtn_json = response.json()
            return {"status": "ok", "msg": rtn_json}

    except Exception as e:
        print(e)
        logger.error(str(e))
        return {"status":"error","msg": str(e)}

def get_doc_id(userid, filename):

    sql = f'SELECT `id`, userid, filename, status FROM tb_llm_doc where userid="{userid}" and filename="{filename}"'  # 대상 파일 선택
    try:
        mariadb_conn = pymysql.connect(
            user=opds_system_db_info["id"],
            password=opds_system_db_info["pwd"],
            database=opds_system_db_info["database"],
            host=opds_system_db_info["address"],
            port=opds_system_db_info["port"]
        )
        cs = mariadb_conn.cursor()
        cs.execute(sql)
        rs = cs.fetchall()
        filename_df = pd.DataFrame(rs, columns=['id', 'userid', 'filename', 'status'])
        cs.close()
        mariadb_conn.close()

        for row in filename_df.iterrows():
            id = row[1]['id']
            return id

    except Exception as e:
        logger.error(e)
        return None

def get_code_byemail(email):
    rtn_json = send_json_post_qeury(url_path=MANAGEMENT_SERVICE, method='get_usercode', body={"email": email})
    data_json = rtn_json['msg']
    auth = data_json['auth']
    if auth is True:
        return data_json['user_code']
    else:
        return None


def insert_fileinfo(userid, file_name, filesize):
    try:
        with mariadb_manager.get_session() as db:
            db.execute(
                text("""DELETE FROM tb_llm_doc
                                  WHERE filename=:filename AND userid=:userid"""),
                {'filename': file_name, 'userid': userid}
            )
            logger.debug("DELETE 쿼리 성공")
            status = 'upload'
            uploaded = datetime.now(timezone('Asia/Seoul')).strftime("%Y-%m-%d %H:%M:%S.%f")

            insert_query = text("""INSERT INTO tb_llm_doc
                                 (filename, filesize, status, uploaded, userid)
                                 VALUES (:filename, :filesize, :status, :uploaded, :userid)""")

            logger.debug(
                f"INSERT 파라미터: filename={file_name}, filesize={filesize}, status={status}, uploaded={uploaded}, userid={userid}")

            db.execute(insert_query, {
                'filename': file_name,
                'filesize': filesize,
                'status': status,
                'uploaded': uploaded,
                'userid': userid
            })
            logger.debug("INSERT 쿼리 성공")
            result = db.execute(
                text("""SELECT id FROM tb_llm_doc
                                WHERE userid=:userid AND filename=:filename"""),
                {'userid': userid, 'filename': file_name}
            )
            doc_id = result.scalar()
            return doc_id

    except Exception as e:
        logger.error(f"Error inserting file info: {str(e)}")
        return None


@app.post("/chatapi/files/upload/single/",
          response_model=UploadResponse,
          summary="JWT 인증이 필요한 단일 파일 업로드",
          description="JWT 토큰 인증 후 이메일 주소와 단일 파일을 업로드합니다.")
async def upload_single_file(
        email: str = Form(..., description="사용자의 이메일 주소", examples="test@gmail.com"),
        upload_file: UploadFile = File(..., description="업로드할 파일"),
        token_data: dict = Depends(verify_token)
):
    """
    JWT 인증이 필요한 단일 파일 업로드 API
    """
    try:
        if not "@" in email:
            raise HTTPException(
                status_code=400,
                detail="올바른 이메일 주소를 입력해주세요"
            )

        file_responses = []
        total_size = 0
        code = get_code_byemail(email)

        file_path = os.path.join(UPLOAD_DIRECTORY, upload_file.filename)
        dir_path = os.path.dirname(file_path)
        os.makedirs(dir_path, exist_ok=True)

        content = await upload_file.read()
        with open(file_path, "wb") as buffer:
            buffer.write(content)
            file_size = len(content)
            total_size += file_size

        # Rest of your file processing code...
        try:
            client = Minio(minio_address,
                           access_key=accesskey,
                           secret_key=secretkey, secure=False)
            client.fput_object(code, upload_file.filename, file_path)
            stat = client.stat_object(code, upload_file.filename)
            object_size = stat.size
            logger.debug(f"Minio pub finish{email}, {upload_file.filename} {object_size}")

            doc_id = insert_fileinfo(code, upload_file.filename, object_size)
            if doc_id is None:
                logger.error(f"{upload_file.filename} register error")
                raise Exception("None")
            prep_msg = json.dumps({'user_email': email, 'doc_id': doc_id, 'file_name': upload_file.filename})

            credentials = pika.PlainCredentials(mqtt_id, mqtt_pwd)
            param = pika.ConnectionParameters(mqtt_address, mqtt_port, mqtt_virtualhost, credentials)
            connection = pika.BlockingConnection(param)

            OPDS_CHANNEL = connection.channel()
            OPDS_CHANNEL.queue_declare(queue=OPDS_RREP_REQ_Q)
            OPDS_CHANNEL.basic_publish(exchange='',
                                       routing_key=OPDS_RREP_ROUTE,
                                       body=prep_msg)
            OPDS_CHANNEL.close()
            logger.debug(f"Preprocess MSG Published{email}, {doc_id}, {upload_file.filename}")
            logger.debug(str(prep_msg))
        except Exception as e:
            logger.error(e)

        file_responses.append(
            FileResponse(
                filename=upload_file.filename,
                file_size=file_size,
                content_type=upload_file.content_type
            )
        )

        return UploadResponse(
            email=email,
            files=file_responses,
            total_files=1,
            total_size=total_size
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"파일 업로드 중 오류가 발생했습니다: {str(e)}"
        )


@app.post("/chatapi/files/upload/",
          response_model=UploadResponse,
          summary="JWT 인증이 필요한 다중 파일 업로드",
          description="JWT 토큰 인증 후 이메일 주소와 여러 파일을 업로드합니다.")
async def upload_files(
        email: str = Form(..., description="사용자의 이메일 주소", examples="test@gmail.com"),
        upload_files: List[UploadFile] = File(..., description="업로드할 파일들"),
        token_data: dict = Depends(verify_token)
):
    """
    JWT 인증이 필요한 다중 파일 업로드 API
    Parameters:
    - **email**: 사용자 이메일 주소
    - **files**: 업로드할 파일 리스트
    - **token**: JWT 토큰 (Authorization 헤더)
    """
    # 토큰의 이메일과 요청의 이메일이 일치하는지 확인
    if token_data["sub"] != email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email in token does not match with request email"
        )

    try:
        if not "@" in email:
            raise HTTPException(
                status_code=400,
                detail="올바른 이메일 주소를 입력해주세요"
            )

        if not upload_files:
            raise HTTPException(
                status_code=400,
                detail="최소 하나 이상의 파일을 업로드해주세요"
            )

        file_responses = []
        total_size = 0
        code = get_code_byemail(email)
        logger.debug(f"user code: {code}")
        for upload_file in upload_files:
            file_path = os.path.join(UPLOAD_DIRECTORY, upload_file.filename)
            dir_path = os.path.dirname(file_path)
            os.makedirs(dir_path, exist_ok=True)

            with open(file_path, "wb") as buffer:
                content = await upload_file.read()
                buffer.write(content)
                file_size = len(content)
                total_size += file_size

            success_file_list = []
            logger.debug(f"File Path: {file_path}")
            try:
                client = Minio(minio_address,
                               access_key=accesskey,
                               secret_key=secretkey, secure=False)
                client.fput_object(code, upload_file.filename, file_path)
                stat = client.stat_object(code, upload_file.filename)
                object_size = stat.size
                logger.debug(f"Minio pub finish{email}, {upload_file.filename} {object_size}")

                doc_id = insert_fileinfo(code, upload_file.filename, object_size)
                prep_msg = json.dumps({'user_email': email, 'doc_id': doc_id, 'file_name': upload_file.filename})

                credentials = pika.PlainCredentials(mqtt_id, mqtt_pwd)
                param = pika.ConnectionParameters(mqtt_address, mqtt_port, mqtt_virtualhost, credentials)
                connection = pika.BlockingConnection(param)
                OPDS_CHANNEL = connection.channel()

                OPDS_CHANNEL.queue_declare(queue=OPDS_RREP_REQ_Q)
                OPDS_CHANNEL.basic_publish(exchange='',
                                           routing_key=OPDS_RREP_ROUTE,
                                           body=prep_msg)
                OPDS_CHANNEL.close()
                logger.debug(f"Preprocess MSG Published{email}, {doc_id}, {upload_file.filename}")
                logger.debug(str(prep_msg))
            except Exception as e:
                logger.error(e)

            file_responses.append(
                FileResponse(
                    filename=upload_file.filename,
                    file_size=file_size,
                    content_type=upload_file.content_type
                )
            )

        return UploadResponse(
            email=email,
            files=file_responses,
            total_files=len(upload_files),
            total_size=total_size
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"파일 업로드 중 오류가 발생했습니다: {str(e)}"
        )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=rest_config['port'])