import os
import sys
import yaml
from opensearchpy import OpenSearch, RequestsHttpConnection
import urllib3

# SSL 경고 비활성화
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def load_config():
    """설정 파일 로드"""
    ENV = os.getenv('ENVIRONMENT', 'development')
    
    # 설정 파일 경로 추론
    possible_paths = [
        '../config/svc-set.debug.yaml',
        '../config/svc-set.yaml',
        'config/svc-set.debug.yaml',
        'config/svc-set.yaml'
    ]
    
    config_file = None
    for path in possible_paths:
        if os.path.exists(path):
            config_file = path
            break
            
    if not config_file:
        print("설정 파일을 찾을 수 없습니다.")
        sys.exit(1)
        
    print(f"Using config file: {config_file}")
    with open(config_file, 'r', encoding='utf-8') as f:
        return yaml.load(f, Loader=yaml.FullLoader)

def main():
    try:
        config = load_config()
        os_conf = config['database']['vector_db_opensearch']
        
        print(f"\nOpenSearch 접속 시도: {os_conf['address']}:{os_conf['port']}...")
        
        client = OpenSearch(
            hosts=[{'host': os_conf['address'], 'port': os_conf['port']}],
            http_auth=(os_conf['id'], os_conf['pwd']),
            http_compress=True,
            use_ssl=True,
            verify_certs=False,
            ssl_show_warn=False,
            timeout=30,
            connection_class=RequestsHttpConnection
        )
        
        if not client.ping():
            print("OpenSearch 연결 실패!")
            return

        print("OpenSearch 연결 성공!\n")
        
        # user_code_로 시작하는 인덱스 조회
        # format='json'으로 받아서 처리
        try:
            indices = client.cat.indices(index="user_code_*", format="json")
        except Exception as e:
            # 인덱스가 하나도 없으면 에러가 날 수 있음 (404 등)
            print("생성된 user_code_* 인덱스가 없습니다.")
            indices = []

        total_docs = 0
        
        if not indices:
            print("데이터가 없습니다.")
        else:
            print(f"{'Index Name':<60} | {'Docs':<10} | {'Size':<10}")
            print("-" * 85)
            
            for idx in indices:
                name = idx['index']
                docs = idx['docs.count']
                size = idx['store.size']
                print(f"{name:<60} | {docs:<10} | {size:<10}")
                
                if docs and docs.isdigit():
                    total_docs += int(docs)
            
            print("-" * 85)
            print(f"총 인덱스 수: {len(indices)}")
            print(f"총 문서 수: {total_docs}")

    except Exception as e:
        print(f"오류 발생: {e}")

if __name__ == "__main__":
    main()

