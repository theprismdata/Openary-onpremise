#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenSearch와 Qdrant의 모든 데이터를 삭제하는 스크립트
theprismdata@gmail.com
"""

import yaml
import sys
import os
import requests
from requests.auth import HTTPBasicAuth
import urllib3

# SSL 경고 비활성화
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def load_config():
    """설정 파일을 로드합니다."""
    # theprismdata@gmail.com
    config_file = 'config/svc-set.debug.yaml'
    if not os.path.exists(config_file):
        print(f"설정 파일을 찾을 수 없습니다: {config_file}")
        sys.exit(1)
    
    with open(config_file) as f:
        config = yaml.load(f, Loader=yaml.FullLoader)
    
    return config

def delete_all_opensearch_indices(auto_confirm=False):
    """OpenSearch의 모든 인덱스를 삭제합니다."""
    # theprismdata@gmail.com
    config = load_config()
    opensearch_config = config['database']['vector_db_opensearch']
    
    base_url = f"https://{opensearch_config['address']}:{opensearch_config['port']}"
    auth = HTTPBasicAuth(opensearch_config['id'], opensearch_config['pwd'])
    
    try:
        # 연결 테스트
        response = requests.get(f"{base_url}/", auth=auth, verify=False, timeout=10)
        response.raise_for_status()
        version = response.json().get('version', {}).get('number', 'unknown')
        print(f"OpenSearch 연결 성공: {version}")
        
        # 모든 인덱스 가져오기
        response = requests.get(f"{base_url}/_cat/indices?format=json", auth=auth, verify=False, timeout=10)
        response.raise_for_status()
        indices_data = response.json()
        
        # 시스템 인덱스 제외
        system_indices = ['.opensearch', '.opendistro', '.kibana', '.plugins']
        user_indices = [idx['index'] for idx in indices_data 
                       if not any(idx['index'].startswith(sys_idx) for sys_idx in system_indices)]
        
        if not user_indices:
            print("삭제할 OpenSearch 인덱스가 없습니다.")
            return
        
        print(f"\n삭제할 OpenSearch 인덱스 목록:")
        for idx in user_indices:
            print(f"  - {idx}")
        
        # 확인
        if not auto_confirm:
            response = input(f"\n총 {len(user_indices)}개의 인덱스를 삭제하시겠습니까? (yes/no): ")
            if response.lower() != 'yes':
                print("취소되었습니다.")
                return
        else:
            print(f"\n총 {len(user_indices)}개의 인덱스를 삭제합니다...")
        
        # 인덱스 삭제
        deleted_count = 0
        for idx in user_indices:
            try:
                delete_response = requests.delete(f"{base_url}/{idx}", auth=auth, verify=False, timeout=30)
                delete_response.raise_for_status()
                print(f"✓ 인덱스 삭제 성공: {idx}")
                deleted_count += 1
            except Exception as e:
                print(f"✗ 인덱스 삭제 실패: {idx} - {str(e)}")
        
        print(f"\nOpenSearch 인덱스 삭제 완료: {deleted_count}/{len(user_indices)}")
        
    except Exception as e:
        print(f"OpenSearch 오류: {str(e)}")
        sys.exit(1)

def delete_all_qdrant_collections(auto_confirm=False):
    """Qdrant의 모든 컬렉션을 삭제합니다."""
    # theprismdata@gmail.com
    config = load_config()
    qdrant_config = config['database']['vector_db_qdrant']
    
    base_url = f"http://{qdrant_config['address']}:{qdrant_config['port']}"
    headers = {
        'api-key': qdrant_config['api-key'],
        'Content-Type': 'application/json'
    }
    
    try:
        # 모든 컬렉션 가져오기
        response = requests.get(f"{base_url}/collections", headers=headers, timeout=10)
        response.raise_for_status()
        collections_data = response.json()
        
        collections = [col['name'] for col in collections_data.get('result', {}).get('collections', [])]
        
        if not collections:
            print("삭제할 Qdrant 컬렉션이 없습니다.")
            return
        
        print(f"\n삭제할 Qdrant 컬렉션 목록:")
        for col in collections:
            print(f"  - {col}")
        
        # 확인
        if not auto_confirm:
            response = input(f"\n총 {len(collections)}개의 컬렉션을 삭제하시겠습니까? (yes/no): ")
            if response.lower() != 'yes':
                print("취소되었습니다.")
                return
        else:
            print(f"\n총 {len(collections)}개의 컬렉션을 삭제합니다...")
        
        # 컬렉션 삭제
        deleted_count = 0
        for col in collections:
            try:
                delete_response = requests.delete(f"{base_url}/collections/{col}", headers=headers, timeout=30)
                delete_response.raise_for_status()
                print(f"✓ 컬렉션 삭제 성공: {col}")
                deleted_count += 1
            except Exception as e:
                print(f"✗ 컬렉션 삭제 실패: {col} - {str(e)}")
        
        print(f"\nQdrant 컬렉션 삭제 완료: {deleted_count}/{len(collections)}")
        
    except Exception as e:
        print(f"Qdrant 오류: {str(e)}")
        sys.exit(1)

def main():
    """메인 함수"""
    # theprismdata@gmail.com
    import argparse
    
    parser = argparse.ArgumentParser(description='OpenSearch 및 Qdrant 데이터 삭제 스크립트')
    parser.add_argument('--auto', action='store_true', help='확인 없이 자동으로 삭제')
    parser.add_argument('--opensearch-only', action='store_true', help='OpenSearch만 삭제')
    parser.add_argument('--qdrant-only', action='store_true', help='Qdrant만 삭제')
    
    args = parser.parse_args()
    
    auto_confirm = args.auto
    
    if args.opensearch_only:
        delete_all_opensearch_indices(auto_confirm)
    elif args.qdrant_only:
        delete_all_qdrant_collections(auto_confirm)
    else:
        print("=" * 60)
        print("OpenSearch 및 Qdrant 데이터 삭제 스크립트")
        print("=" * 60)
        
        if not auto_confirm:
            print("\n[1] OpenSearch 인덱스 삭제")
            print("[2] Qdrant 컬렉션 삭제")
            print("[3] 모두 삭제")
            print("[0] 취소")
            
            choice = input("\n선택하세요 (0-3): ")
            
            if choice == '1':
                delete_all_opensearch_indices()
            elif choice == '2':
                delete_all_qdrant_collections()
            elif choice == '3':
                delete_all_opensearch_indices()
                print("\n" + "=" * 60 + "\n")
                delete_all_qdrant_collections()
            else:
                print("취소되었습니다.")
                return
        else:
            delete_all_opensearch_indices(auto_confirm)
            print("\n" + "=" * 60 + "\n")
            delete_all_qdrant_collections(auto_confirm)
    
    print("\n작업 완료!")

if __name__ == "__main__":
    main()
