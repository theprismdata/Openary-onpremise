"""
ML 기반 의도 라우터 (KoBERT 사용)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from intent_classification.intent_classifier import IntentClassifierTrainer, ClassificationResult

Intent = Literal['general', 'file_search', 'analytical', 'technical', 'reasoning', 'creative', 'unknown']

@dataclass(frozen=True)
class RouteResult:
    intent: Intent
    confidence: float
    reason: str
    probabilities: dict[str, float] | None = None


class MLIntentRouter:
    """ML 기반 의도 라우터"""
    
    def __init__(self, model_dir: str = 'models/intent_classifier', confidence_threshold: float = 0.5):
        # theprismdata@gmail.com
        """
        Args:
            model_dir: 학습된 모델이 저장된 디렉토리
            confidence_threshold: 의도 분류 확신도 임계값 (이하면 unknown 처리)
        """
        self.classifier = IntentClassifierTrainer(model_dir=model_dir)
        self.confidence_threshold = confidence_threshold
        
        # 모델 로드
        try:
            self.classifier.load_model()
        except FileNotFoundError:
            print(f"[WARNING] Model not found in {model_dir}. Please train the model first.")
            self.classifier = None
    
    def route_intent(self, query: str) -> RouteResult:
        # theprismdata@gmail.com
        """
        쿼리의 의도를 분류하여 라우팅 결정
        
        Args:
            query: 사용자 질의
            
        Returns:
            RouteResult: 의도, 확신도, 이유
        """
        q = query.strip()
        
        if not q:
            return RouteResult('unknown', 0.0, 'empty query', None)
        
        if self.classifier is None:
            return RouteResult('unknown', 0.0, 'model not loaded', None)
        
        # ML 모델로 예측
        result: ClassificationResult = self.classifier.predict(query)
        
        # 확신도가 임계값 이하면 unknown
        if result.confidence < self.confidence_threshold:
            return RouteResult(
                'unknown',
                result.confidence,
                f'low confidence (< {self.confidence_threshold})',
                result.probabilities
            )
        
        # 의도별 라우팅 설명
        routing_explanation = {
            'general': 'General knowledge / Small talk -> Web search or LLM direct answer',
            'file_search': 'Internal documents / RAG required -> Embedding search',
            'analytical': 'Data analysis / Statistics -> OpenAI (Data Analyst Persona)',
            'technical': 'Coding / System Architecture -> Claude (Technical Expert Persona)',
            'reasoning': 'Complex problem solving -> Claude (Reasoning Expert Persona)',
            'creative': 'Content creation / Ideation -> OpenAI (Creative Persona)'
        }
        
        return RouteResult(
            result.intent,
            result.confidence,
            routing_explanation.get(result.intent, 'classified by ML model'),
            result.probabilities
        )


def route_intent(query: str, model_dir: str = 'models/intent_classifier') -> RouteResult:
    # theprismdata@gmail.com
    """
    편의 함수: 쿼리를 라우팅
    
    Args:
        query: 사용자 질의
        model_dir: 모델 디렉토리
        
    Returns:
        RouteResult
    """
    router = MLIntentRouter(model_dir=model_dir)
    return router.route_intent(query)


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) > 1:
        query = ' '.join(sys.argv[1:])
        result = route_intent(query)
        print(f"Query: {query}")
        print(f"Intent: {result.intent}")
        print(f"Confidence: {result.confidence:.4f}")
        print(f"Reason: {result.reason}")
        if result.probabilities:
            print("Probabilities:")
            for intent, prob in result.probabilities.items():
                print(f"  {intent}: {prob:.4f}")
    else:
        # 테스트 샘플
        samples = [
            '너는 누구야?',
            '이 파일 내용 요약해줘',
            '오늘 날씨 어때?',
            '매출 데이터 분석해줘',
            '파이썬 코드 짜줘',
            '마케팅 슬로건 제안해줘',
            '이 문제의 원인을 논리적으로 설명해줘'
        ]
        
        router = MLIntentRouter()
        
        print("=" * 60)
        print("ML-based Intent Router Test")
        print("=" * 60)
        
        for sample in samples:
            result = router.route_intent(sample)
            print(f"\nQuery: {sample}")
            print(f"  -> Intent: {result.intent} (confidence: {result.confidence:.4f})")
            print(f"  -> Reason: {result.reason}")
            if result.probabilities:
                probs_str = ', '.join([f"{k}={v:.2f}" for k, v in result.probabilities.items()])
                print(f"  -> Probs: {probs_str}")
