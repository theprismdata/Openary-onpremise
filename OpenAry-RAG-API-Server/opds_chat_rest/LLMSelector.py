import json
import sys
from enum import Enum
import requests
from langchain_community.llms.ollama import Ollama
from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI
from typing import Optional
from langchain.llms.base import LLM
from huggingface_hub import InferenceClient
from pydantic import BaseModel, Field
from typing import Dict
from typing import List
from typing import Any
from intent_classification.ml_intent_router import MLIntentRouter

class QuestionIntent(Enum):
    ANALYTICAL = "analytical"    # 데이터 분석, 비즈니스 분석
    CREATIVE = "creative"        # 창의적 글쓰기, 아이디어 제안
    TECHNICAL = "technical"      # 기술 문서, 코드 관련
    REASONING = "reasoning"      # 복잡한 추론, 의사결정
    GENERAL = "general"         # 일반적인 대화


class HuggingFaceInference(LLM):
    client: Optional[InferenceClient] = None
    model: str = Field(..., description="The model to use for inference")
    api_key: str = Field(..., description="HuggingFace API key")
    temperature: float = Field(default=0.7, description="Sampling temperature")
    max_tokens: int = Field(default=500, description="Maximum number of tokens to generate")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.client = InferenceClient(provider="hf-inference", model=self.model, token=self.api_key)

    def _call(self, prompt: str, stop: Optional[List[str]] = None) -> str:
        response = self.client.text_generation(
            prompt,
            temperature=self.temperature,
            max_new_tokens=self.max_tokens,
            repetition_penalty=1.03,
        )
        return response

    @property
    def _llm_type(self) -> str:
        return "huggingface_inference"

    @property
    def _identifying_params(self) -> Dict[str, Any]:
        return {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

class LLMSelector:
    def __init__(self, Ollama_model, Ollama_address, logger, config: dict):
        self.config = config
        self.models = {}
        self.RUN_MODE = 'API'
        self.default_model = None
        self.logger = logger
        self.Ollama_model = Ollama_model
        self.Ollama_address = Ollama_address
        self._initialize_llms()
        self._set_default_model()

    def download_ollama(self):
        if not self.Ollama_model or not self.Ollama_address:
            self.logger.warning("Ollama 모델 또는 주소가 설정되지 않아 Ollama 다운로드를 건너뜁니다.")
            return
            
        try:
            self.logger.info("Ollama model check")
            method = "api/tags"
            url = f"{self.Ollama_address}/{method}"
            headers = {'Content-Type': 'application/json', 'charset': 'UTF-8', 'Accept': '*/*'}

            response = requests.get(url, headers=headers)
            model_list = []
            if response.status_code == 200:
                rtn_json = response.json()
                models = rtn_json['models']
                if len(models) > 0:
                    for model_meta in models:
                        model_list.append(model_meta['model'])

            if self.Ollama_model not in model_list:
                self.logger.info(f"Ollama {self.Ollama_model} pull")
                method = "api/pull"
                url = f"{self.Ollama_address}/{method}"
                headers = {'Content-Type': 'application/json', 'charset': 'UTF-8', 'Accept': '*/*'}
                body = {"model": self.Ollama_model}
                response = requests.post(url, headers=headers,
                                         data=json.dumps(body, ensure_ascii=False, indent="\t"))
                if response.status_code == 200:
                    rtn_text = response.text
                    print(rtn_text)
            else:
                self.logger.info(f"Ollama {self.Ollama_model} found")
        except Exception as e:
            self.logger.warning(f"Ollama 서버 연결 오류: {e}")
            self.logger.warning("Ollama 서버가 실행되지 않았거나 연결할 수 없습니다. Ollama 관련 기능을 건너뜁니다.")

    def _initialize_llms(self):
        """LLM 초기화"""
        try:
            self.RUN_MODE = self.config['langmodel']['RUN_MODE']
            if self.RUN_MODE == 'LOCAL':
                # Ollama 초기화
                if 'Ollama' in self.config['langmodel']['LOCAL'] and self.Ollama_model and self.Ollama_address:
                    self.models['Ollama'] = Ollama(
                        model=self.config['langmodel']['LOCAL']['Ollama']['chat_model'],
                        base_url=self.config['langmodel']['LOCAL']['Ollama']['address']
                    )
                    # load model
                    self.download_ollama()
                else:
                    self.logger.warning("LOCAL 모드이지만 Ollama 설정이 없습니다. 사용 가능한 모델이 없을 수 있습니다.")
            elif self.RUN_MODE == 'API':
                # Claude 초기화
                if 'Claude' in self.config['langmodel']['API']:
                    self.models['Claude'] = ChatAnthropic(
                        model=self.config['langmodel']['API']['Claude']['chat_model'],
                        anthropic_api_key=self.config['langmodel']['API']['Claude']['apikey'],
                        temperature=0.7,
                        streaming=False  # 스트리밍 비활성화 (invoke 호출 문제 해결)
                    )

                # Gemma 초기화 (주석 처리)
                """
                if 'huggingface' in self.config['langmodel']['API']:
                    self.models['Gemma'] = HuggingFaceInference(
                        model=self.config['langmodel']['API']['huggingface']['model'],
                        api_key=self.config['langmodel']['API']['huggingface']['api_key'],
                        temperature=self.config['langmodel']['API']['huggingface']['temperature'],
                        max_tokens=self.config['langmodel']['API']['huggingface']['max_token'],
                    )
                """

                # OpenAI 초기화
                if 'OpenAI' in self.config['langmodel']['API']:
                    self.models['OpenAI'] = ChatOpenAI(
                        model=self.config['langmodel']['API']['OpenAI']['chat_model'],
                        temperature=0,
                        max_tokens=1000,
                        openai_api_key=self.config['langmodel']['API']['OpenAI']['apikey'],
                        streaming=True  # 스트리밍 활성화
                    )

                # Remote Ollama 초기화
                if 'Remote' in self.config['langmodel']['API'] and 'Ollama' in self.config['langmodel']['API'][
                    'Remote']:
                    self.models['RemoteOllama'] = Ollama(
                        model=self.config['langmodel']['API']['Remote']['Ollama']['chat_model'],
                        base_url=self.config['langmodel']['API']['Remote']['Ollama']['address']
                    )

        except Exception as e:
            self.logger.error(f"Error initializing LLMs: {str(e)}")
            raise

    def _set_default_model(self):
        """기본 모델 설정"""
        # Remote의 Ollama를 기본 모델로 설정
        if self.RUN_MODE == 'API':
            self.default_model = self.models.get('RemoteOllama')

            if self.default_model is None:
                # Huggingface는 주석 처리했으므로 OpenAI와 Claude만 남음
                self.default_model = self.models.get('OpenAI', self.models.get('Claude'))

        elif self.RUN_MODE == 'LOCAL':
            self.default_model = self.models.get('Ollama')
            if self.default_model is None:
                self.logger.warning("LOCAL 모드에서 사용 가능한 Ollama 모델이 없습니다.")

        if self.default_model is None:
            self.logger.warning("사용 가능한 LLM 모델이 없습니다. 일부 기능이 제한될 수 있습니다.")
            # raise ValueError("No LLM models available")  # 오류 대신 경고로 처리

    def _classify_intent(self, question: str) -> QuestionIntent:
        """MLIntentRouter를 사용하여 질문의 의도를 분류하는 함수"""
        if self.RUN_MODE == 'LOCAL':
            return QuestionIntent.GENERAL
            
        if question == "default":
            return QuestionIntent.GENERAL
            
        try:
            # MLIntentRouter 초기화 (캐싱 고려 가능)
            router = MLIntentRouter()
            
            # 의도 분류 수행
            result = router.route_intent(question)
            
            # 결과 매핑
            intent_map = {
                'analytical': QuestionIntent.ANALYTICAL,
                'technical': QuestionIntent.TECHNICAL,
                'reasoning': QuestionIntent.REASONING,
                'creative': QuestionIntent.CREATIVE,
                'general': QuestionIntent.GENERAL,
                'file_search': QuestionIntent.GENERAL, # 파일 검색은 LLM 선택 관점에서는 General 또는 RAG용 기본 모델
                'unknown': QuestionIntent.GENERAL
            }
            
            classified_intent = intent_map.get(result.intent, QuestionIntent.GENERAL)
            self.logger.info(f"질문 의도 분류: {question[:30]}... -> {classified_intent.value} (conf: {result.confidence:.2f})")
            
            return classified_intent

        except Exception as e:
            self.logger.error(f"Error in ML intent classification: {str(e)}")
            return QuestionIntent.GENERAL

    def select_llm(self, question: str) -> Optional[LLM]:
        """질문 의도에 따라 최적의 LLM 선택"""
        # default 문자열이 입력된 경우 기본 모델 반환
        if self.RUN_MODE == 'API':
            if question == "default":
                return self.default_model

            # ML 기반 의도 분류 사용
            try:
                intent = self._classify_intent(question)
                
                if intent == QuestionIntent.ANALYTICAL:
                    return self.models.get('OpenAI')

                elif intent == QuestionIntent.TECHNICAL:
                    # TECHNICAL 의도는 항상 Claude 사용 (코드/기술 문서 관련)
                    claude = self.models.get('Claude')
                    return claude if claude else self.default_model

                elif intent == QuestionIntent.REASONING:
                    return self.models.get('Claude')

                elif intent == QuestionIntent.CREATIVE:
                    return self.models.get('OpenAI')

                else:  # GENERAL
                    return self.default_model
            except Exception as e:
                self.logger.error(f"Error selecting LLM: {str(e)}")
                return self.default_model
        else:  # LOCAL 모드
            ollama_model = self.models.get('Ollama')
            if ollama_model is None:
                self.logger.warning("LOCAL 모드에서 사용 가능한 Ollama 모델이 없습니다.")
            return ollama_model

    def get_fallback_llm(self, failed_llm: LLM) -> Optional[LLM]:
        """
        실패한 LLM에 대한 대체 LLM 반환
        작성자: theprismdata@gmail.com
        """
        # OpenAI 오류 시 Claude 모델로 먼저 시도
        if isinstance(failed_llm, ChatOpenAI):
            claude_model = self.models.get('Claude')
            if claude_model:
                self.logger.info("OpenAI API 오류 감지, Claude 모델로 전환합니다.")
                return claude_model
            # Claude가 없으면 기본 모델 시도
            if self.default_model and self.default_model != failed_llm:
                self.logger.info("OpenAI API 오류 감지, 기본 모델로 전환합니다.")
                return self.default_model
        
        # Claude 오류 시 기본 모델로 먼저 시도
        if isinstance(failed_llm, ChatAnthropic):
            if self.default_model and self.default_model != failed_llm:
                self.logger.info("Claude API 오류 감지, 기본 모델로 전환합니다.")
                return self.default_model
        
        # 기타 오류 시 기본 모델 시도
        if self.default_model and self.default_model != failed_llm:
            return self.default_model
        
        return None

    def get_llm_info(self, llm: LLM) -> str:
        """선택된 LLM 정보 반환"""
        if isinstance(llm, ChatAnthropic):
            return "Claude"
        elif isinstance(llm, HuggingFaceInference):
            return "Gemma"
        elif isinstance(llm, ChatOpenAI):
            return "OpenAI"
        elif isinstance(llm, Ollama):
            return "Ollama"
        return "Unknown LLM"