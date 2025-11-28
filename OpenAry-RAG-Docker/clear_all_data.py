#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenSearch, Qdrant, pgvector의 모든 데이터를 삭제하는 스크립트
사용자: theprismdata@gmail.com
"""

import psycopg2
import requests
from qdrant_client import QdrantClient
from qdrant_client.http import models
from opensearchpy import OpenSearch
import urllib3

# SSL 경고 비활성화
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 설정 정보
POSTGRES_CONFIG = {
    'host': 'localhost',
    'port': 5432,
    'user': 'genai',
    'password': 'openary',
    'database': 'genai_svc_dev'
}

OPENSEARCH_CONFIG = {
    'host': 'localhost',
    'port': 9200,
    'username': 'admin',
    'password': 'admin',
    'use_ssl': True,
    'verify_certs': False
}

QDRANT_CONFIG = {
    'url': 'http://localhost:6333',
    'api_key': 'qdrant_api_admin'
}

# 시스템 인덱스 목록 (삭제하지 않을 인덱스)
SYSTEM_INDICES = [
    '.opensearch-observability',
    '.opendistro',
    '.opensearch',
    '.kibana',
    '.plugins',
    '.security',
    '.opendistro_security',
    '.opensearch_security'
]


def clear_pgvector():
    """pgvector의 모든 사용자 테이블 삭제"""
    print("\n=== pgvector 데이터 삭제 시작 ===")
    try:
        conn = psycopg2.connect(**POSTGRES_CONFIG)
        cursor = conn.cursor()
        
        # 모든 사용자 테이블 조회 (public 스키마의 테이블 중 vector 컬럼이 있는 테이블)
        cursor.execute("""
            SELECT tablename 
            FROM pg_tables 
            WHERE schemaname = 'public'
            AND tablename NOT LIKE 'pg_%'
            AND tablename NOT IN ('spatial_ref_sys')
        """)
        
        tables = cursor.fetchall()
        deleted_count = 0
        
        for (table_name,) in tables:
            try:
                # 테이블에 vector 컬럼이 있는지 확인
                cursor.execute(f"""
                    SELECT column_name 
                    FROM information_schema.columns 
                    WHERE table_schema = 'public' 
                    AND table_name = '{table_name}' 
                    AND column_name = 'vector'
                """)
                
                if cursor.fetchone():
                    # vector 컬럼이 있는 테이블 삭제
                    cursor.execute(f'DROP TABLE IF EXISTS public."{table_name}" CASCADE')
                    conn.commit()
                    print(f"  ✓ 테이블 삭제: {table_name}")
                    deleted_count += 1
            except Exception as e:
                print(f"  ✗ 테이블 삭제 실패 ({table_name}): {str(e)}")
                conn.rollback()
        
        cursor.close()
        conn.close()
        
        print(f"pgvector 삭제 완료: {deleted_count}개 테이블 삭제")
        return True
        
    except Exception as e:
        print(f"pgvector 삭제 오류: {str(e)}")
        return False


def clear_opensearch():
    """OpenSearch의 모든 사용자 인덱스 삭제"""
    print("\n=== OpenSearch 데이터 삭제 시작 ===")
    try:
        client = OpenSearch(
            hosts=[{'host': OPENSEARCH_CONFIG['host'], 'port': OPENSEARCH_CONFIG['port']}],
            http_auth=(OPENSEARCH_CONFIG['username'], OPENSEARCH_CONFIG['password']),
            use_ssl=OPENSEARCH_CONFIG['use_ssl'],
            verify_certs=OPENSEARCH_CONFIG['verify_certs']
        )
        
        # 모든 인덱스 조회
        indices = client.indices.get_alias(index="*")
        deleted_count = 0
        
        for index_name in indices.keys():
            # 시스템 인덱스는 건너뛰기
            if any(index_name.startswith(sys_idx) for sys_idx in SYSTEM_INDICES):
                continue
            
            try:
                client.indices.delete(index=index_name)
                print(f"  ✓ 인덱스 삭제: {index_name}")
                deleted_count += 1
            except Exception as e:
                print(f"  ✗ 인덱스 삭제 실패 ({index_name}): {str(e)}")
        
        print(f"OpenSearch 삭제 완료: {deleted_count}개 인덱스 삭제")
        return True
        
    except Exception as e:
        print(f"OpenSearch 삭제 오류: {str(e)}")
        return False


def clear_qdrant():
    """Qdrant의 모든 컬렉션 삭제"""
    print("\n=== Qdrant 데이터 삭제 시작 ===")
    try:
        client = QdrantClient(
            url=QDRANT_CONFIG['url'],
            api_key=QDRANT_CONFIG['api_key']
        )
        
        # 모든 컬렉션 조회
        collections = client.get_collections()
        deleted_count = 0
        
        for collection in collections.collections:
            collection_name = collection.name
            try:
                client.delete_collection(collection_name=collection_name)
                print(f"  ✓ 컬렉션 삭제: {collection_name}")
                deleted_count += 1
            except Exception as e:
                print(f"  ✗ 컬렉션 삭제 실패 ({collection_name}): {str(e)}")
        
        print(f"Qdrant 삭제 완료: {deleted_count}개 컬렉션 삭제")
        return True
        
    except Exception as e:
        print(f"Qdrant 삭제 오류: {str(e)}")
        return False


def main():
    """메인 함수"""
    print("=" * 50)
    print("OpenSearch, Qdrant, pgvector 데이터 삭제 스크립트")
    print("=" * 50)
    
    # 사용자 확인
    confirm = input("\n모든 데이터를 삭제하시겠습니까? (yes/no): ")
    if confirm.lower() != 'yes':
        print("작업이 취소되었습니다.")
        return
    
    results = []
    
    # 각 서비스 데이터 삭제
    results.append(("pgvector", clear_pgvector()))
    results.append(("OpenSearch", clear_opensearch()))
    results.append(("Qdrant", clear_qdrant()))
    
    # 결과 요약
    print("\n" + "=" * 50)
    print("삭제 작업 완료")
    print("=" * 50)
    for service, success in results:
        status = "✓ 성공" if success else "✗ 실패"
        print(f"{service}: {status}")


if __name__ == "__main__":
    main()

