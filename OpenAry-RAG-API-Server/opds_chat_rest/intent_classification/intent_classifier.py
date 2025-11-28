"""
KoBERT 기반 의도 분류 모델
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader
from transformers import BertTokenizer, BertModel, get_linear_schedule_with_warmup
from torch.optim import AdamW
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import numpy as np

Intent = Literal['general', 'file_search']

@dataclass
class ClassificationResult:
    intent: Intent
    confidence: float
    probabilities: dict[str, float]


class IntentDataset(Dataset):
    """의도 분류 데이터셋"""
    
    def __init__(self, texts: list[str], labels: list[int], tokenizer, max_length: int = 64):
        # theprismdata@gmail.com
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_length = max_length
    
    def __len__(self):
        return len(self.texts)
    
    def __getitem__(self, idx):
        # theprismdata@gmail.com
        text = self.texts[idx]
        label = self.labels[idx]
        
        encoding = self.tokenizer(
            text,
            add_special_tokens=True,
            max_length=self.max_length,
            padding='max_length',
            truncation=True,
            return_tensors='pt'
        )
        
        return {
            'input_ids': encoding['input_ids'].flatten(),
            'attention_mask': encoding['attention_mask'].flatten(),
            'label': torch.tensor(label, dtype=torch.long)
        }


class IntentClassifier(nn.Module):
    """KoBERT 기반 의도 분류기"""
    
    def __init__(self, n_classes: int = 6, dropout: float = 0.3):
        # theprismdata@gmail.com
        super().__init__()
        self.bert = BertModel.from_pretrained('monologg/kobert')
        self.dropout = nn.Dropout(dropout)
        # 추가 hidden layer로 표현력 증가
        self.hidden = nn.Linear(self.bert.config.hidden_size, 256)
        self.relu = nn.ReLU()
        self.dropout2 = nn.Dropout(dropout)
        self.classifier = nn.Linear(256, n_classes)
    
    def forward(self, input_ids, attention_mask):
        # theprismdata@gmail.com
        outputs = self.bert(
            input_ids=input_ids,
            attention_mask=attention_mask
        )
        pooled_output = outputs.pooler_output
        dropped = self.dropout(pooled_output)
        hidden = self.hidden(dropped)
        activated = self.relu(hidden)
        dropped2 = self.dropout2(activated)
        logits = self.classifier(dropped2)
        return logits


class IntentClassifierTrainer:
    """의도 분류 모델 학습 및 추론"""
    
    def __init__(self, model_dir: str = 'models/intent_classifier'):
        # theprismdata@gmail.com
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        
        self.tokenizer = BertTokenizer.from_pretrained('monologg/kobert')
        self.label_map = {
            'general': 0, 
            'file_search': 1,
            'analytical': 2,
            'technical': 3,
            'reasoning': 4,
            'creative': 5
        }
        self.id_to_label = {v: k for k, v in self.label_map.items()}
        
        # GPU/MPS/ROCm 자동 감지
        if torch.cuda.is_available():
            # NVIDIA CUDA 또는 AMD ROCm (둘 다 'cuda'로 감지됨)
            self.device = torch.device('cuda')
            gpu_name = torch.cuda.get_device_name(0) if torch.cuda.device_count() > 0 else 'Unknown'
            print(f"[DEVICE] Using GPU: {gpu_name}")
        elif hasattr(torch.backends, 'mps') and torch.backends.mps.is_available():
            # Apple Silicon MPS
            self.device = torch.device('mps')
            print(f"[DEVICE] Using Apple MPS")
        else:
            # CPU fallback
            self.device = torch.device('cpu')
            print(f"[DEVICE] Using CPU")
        
        self.model = None
    
    def load_data(self, data_path: str):
        # theprismdata@gmail.com
        """학습 데이터 로드"""
        with open(data_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        texts = [item['text'] for item in data]
        labels = [self.label_map[item['intent']] for item in data]
        
        return texts, labels
    
    def train(
        self,
        train_data_path: str,
        epochs: int = 50,
        batch_size: int = 16,
        learning_rate: float = 5e-5,
        warmup_steps: int = 200,
        validation_split: float = 0.15,
        early_stopping_patience: int = 10,
        gradient_accumulation_steps: int = 2
    ):
        # theprismdata@gmail.com
        """모델 학습 (Gradient Accumulation으로 효과적인 batch size 증가)"""
        print(f"[TRAIN] Starting training (Device: {self.device})")
        
        # 데이터 로드
        texts, labels = self.load_data(train_data_path)
        print(f"[DATA] Total samples: {len(texts)}")
        
        # Train/Validation 분할
        train_texts, val_texts, train_labels, val_labels = train_test_split(
            texts, labels, test_size=validation_split, random_state=42, stratify=labels
        )
        print(f"[DATA] Training samples: {len(train_texts)}, Validation samples: {len(val_texts)}")
        
        # 데이터셋 생성
        train_dataset = IntentDataset(train_texts, train_labels, self.tokenizer)
        val_dataset = IntentDataset(val_texts, val_labels, self.tokenizer)
        
        train_dataloader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
        val_dataloader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)
        
        # 모델 초기화
        self.model = IntentClassifier(n_classes=len(self.label_map), dropout=0.2)
        self.model.to(self.device)
        
        # 옵티마이저 및 스케줄러
        optimizer = AdamW(self.model.parameters(), lr=learning_rate, weight_decay=0.01)
        total_steps = len(train_dataloader) * epochs
        scheduler = get_linear_schedule_with_warmup(
            optimizer,
            num_warmup_steps=warmup_steps,
            num_training_steps=total_steps
        )
        
        # Label Smoothing으로 오버피팅 방지
        loss_fn = nn.CrossEntropyLoss(label_smoothing=0.1)
        
        # Early Stopping 변수
        best_val_accuracy = 0.0
        patience_counter = 0
        best_model_state = None
        
        # 학습 루프
        print(f"[CONFIG] Effective batch size: {batch_size * gradient_accumulation_steps}")
        
        for epoch in range(epochs):
            # Training
            self.model.train()
            total_loss = 0
            correct = 0
            total = 0
            
            for batch_idx, batch in enumerate(train_dataloader):
                input_ids = batch['input_ids'].to(self.device)
                attention_mask = batch['attention_mask'].to(self.device)
                labels = batch['label'].to(self.device)
                
                logits = self.model(input_ids, attention_mask)
                loss = loss_fn(logits, labels)
                
                # Gradient Accumulation
                loss = loss / gradient_accumulation_steps
                loss.backward()
                
                if (batch_idx + 1) % gradient_accumulation_steps == 0:
                    torch.nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
                    optimizer.step()
                    scheduler.step()
                    optimizer.zero_grad()
                
                total_loss += loss.item() * gradient_accumulation_steps
                
                _, predicted = torch.max(logits, 1)
                correct += (predicted == labels).sum().item()
                total += labels.size(0)
            
            train_loss = total_loss / len(train_dataloader)
            train_accuracy = correct / total
            
            # Validation
            self.model.eval()
            val_loss = 0
            val_correct = 0
            val_total = 0
            
            with torch.no_grad():
                for batch in val_dataloader:
                    input_ids = batch['input_ids'].to(self.device)
                    attention_mask = batch['attention_mask'].to(self.device)
                    labels = batch['label'].to(self.device)
                    
                    logits = self.model(input_ids, attention_mask)
                    loss = loss_fn(logits, labels)
                    
                    val_loss += loss.item()
                    
                    _, predicted = torch.max(logits, 1)
                    val_correct += (predicted == labels).sum().item()
                    val_total += labels.size(0)
            
            val_loss = val_loss / len(val_dataloader)
            val_accuracy = val_correct / val_total
            
            print(f"Epoch {epoch+1}/{epochs} - "
                  f"Train Loss: {train_loss:.4f}, Train Acc: {train_accuracy:.4f} | "
                  f"Val Loss: {val_loss:.4f}, Val Acc: {val_accuracy:.4f}")
            
            # Early Stopping & Best Model 저장
            if val_accuracy > best_val_accuracy:
                best_val_accuracy = val_accuracy
                patience_counter = 0
                best_model_state = self.model.state_dict().copy()
                print(f"✓ Best model updated! (Val Acc: {val_accuracy:.4f})")
            else:
                patience_counter += 1
                if patience_counter >= early_stopping_patience:
                    print(f"[EARLY STOP] No improvement for {early_stopping_patience} epochs. Stopping...")
                    break
        
        # Best 모델로 복원
        if best_model_state is not None:
            self.model.load_state_dict(best_model_state)
            print(f"[RESTORE] Best model restored (Val Acc: {best_val_accuracy:.4f})")
        
        # 모델 저장
        self.save_model()
        print(f"[SAVE] Model saved to: {self.model_dir}")
    
    def save_model(self):
        # theprismdata@gmail.com
        """모델 저장"""
        torch.save(self.model.state_dict(), self.model_dir / 'model.pt')
        
        with open(self.model_dir / 'label_map.json', 'w', encoding='utf-8') as f:
            json.dump(self.label_map, f, ensure_ascii=False, indent=2)
    
    def load_model(self):
        # theprismdata@gmail.com
        """저장된 모델 로드"""
        if self.model is None:
            self.model = IntentClassifier(n_classes=len(self.label_map))
        
        model_path = self.model_dir / 'model.pt'
        if not model_path.exists():
            raise FileNotFoundError(f"모델 파일을 찾을 수 없습니다: {model_path}")
        
        self.model.load_state_dict(torch.load(model_path, map_location=self.device))
        self.model.to(self.device)
        self.model.eval()
        
        print(f"[LOAD] Model loaded from: {model_path}")
    
    def predict(self, text: str) -> ClassificationResult:
        # theprismdata@gmail.com
        """텍스트의 의도 예측"""
        if self.model is None:
            self.load_model()
        
        # 토크나이징
        encoding = self.tokenizer(
            text,
            add_special_tokens=True,
            max_length=64,
            padding='max_length',
            truncation=True,
            return_tensors='pt'
        )
        
        input_ids = encoding['input_ids'].to(self.device)
        attention_mask = encoding['attention_mask'].to(self.device)
        
        # 예측
        with torch.no_grad():
            logits = self.model(input_ids, attention_mask)
            probs = torch.softmax(logits, dim=1).cpu().numpy()[0]
        
        # 결과 생성
        predicted_idx = int(np.argmax(probs))
        predicted_intent = self.id_to_label[predicted_idx]
        confidence = float(probs[predicted_idx])
        
        probabilities = {
            self.id_to_label[i]: float(probs[i])
            for i in range(len(probs))
        }
        
        return ClassificationResult(
            intent=predicted_intent,
            confidence=confidence,
            probabilities=probabilities
        )


if __name__ == '__main__':
    # 학습 예제 (최적화된 하이퍼파라미터)
    trainer = IntentClassifierTrainer()
    trainer.train(
        'intent_classification/data/train_intents.json',
        epochs=50,
        batch_size=16,
        learning_rate=5e-5,
        warmup_steps=200,
        validation_split=0.15,
        early_stopping_patience=10,
        gradient_accumulation_steps=2  # Effective batch size: 32
    )
