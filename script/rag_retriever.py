import faiss
import numpy as np
import pandas as pd
from transformers import AutoTokenizer, AutoModel # Cần import model và tokenizer
import torch
import os
import re

# --- Configuration ---
INDEX_FILE = "output/functions.index"                     # File index FAISS đã tạo
ORIGINAL_DATA_FILE = "data/BigVul.csv"   # File CSV chứa code gốc và metadata
EMBEDDING_MODEL_NAME = "microsoft/codebert-base" # !!! PHẢI GIỐNG HỆT model đã dùng tạo embedding
MAX_TOKEN_LENGTH = 512                          # Max length của model

# --- Global Variables (hoặc quản lý trong class) ---
# Load các thành phần dùng nhiều lần một lần để tối ưu
try:
    print("Loading FAISS index...")
    if not os.path.exists(INDEX_FILE):
        raise FileNotFoundError(f"FAISS index file not found at {INDEX_FILE}")
    faiss_index = faiss.read_index(INDEX_FILE)
    print(f"FAISS index loaded. Total vectors: {faiss_index.ntotal}")

    print(f"Loading original data from {ORIGINAL_DATA_FILE}...")
    if not os.path.exists(ORIGINAL_DATA_FILE):
         raise FileNotFoundError(f"Original data file not found at {ORIGINAL_DATA_FILE}")
    # Chỉ load các cột cần thiết để tiết kiệm bộ nhớ
    original_data_df = pd.read_csv(ORIGINAL_DATA_FILE, usecols=['id', 'func_before', 'vul', 'CWE ID']).astype({'CWE ID': 'str'}) # Đọc CWE là string
    print(f"Original data loaded. Shape: {original_data_df.shape}")
    # QUAN TRỌNG: Đảm bảo thứ tự dữ liệu trong DataFrame khớp với thứ tự embeddings trong file .npy
    # Nếu bạn tạo embedding trực tiếp từ DataFrame này thì sẽ khớp.

    print(f"Loading tokenizer and model: {EMBEDDING_MODEL_NAME}...")
    tokenizer = AutoTokenizer.from_pretrained(EMBEDDING_MODEL_NAME)
    model = AutoModel.from_pretrained(EMBEDDING_MODEL_NAME)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    model.eval() # Chuyển sang chế độ inference
    print(f"Model loaded on device: {device}")

except Exception as e:
    print(f"Error initializing retriever components: {e}")
    # Xử lý lỗi nghiêm trọng ở đây, ví dụ exit hoặc raise exception
    faiss_index = None
    original_data_df = None
    tokenizer = None
    model = None
    device = None

def clean_c_cpp_code(code_string):
    """Làm sạch cơ bản mã nguồn C/C++."""
    if not isinstance(code_string, str):
        return "" # Trả về chuỗi rỗng nếu không phải string

    # 1. Loại bỏ comment khối /* ... */
    code_string = re.sub(r'/\*[^*]*\*+(?:[^/*][^*]*\*+)*/', '', code_string)
    # 2. Loại bỏ comment dòng // ...
    code_string = re.sub(r'//.*', '', code_string)
    # 3. Loại bỏ các dòng chỉ chứa khoảng trắng
    code_string = "\n".join(line for line in code_string.splitlines() if line.strip())
    # 4. (Tùy chọn) Chuẩn hóa nhiều khoảng trắng thành một
    code_string = re.sub(r'\s+', ' ', code_string).strip()

    return code_string

# --- Retrieval Function ---
def retrieve_similar_code(query_code: str, k: int) -> list:
    """
    Tìm kiếm k đoạn mã tương tự nhất với query_code trong index FAISS.

    Args:
        query_code: Đoạn mã nguồn C/C++ cần tìm kiếm sự tương đồng.
        k: Số lượng kết quả tương tự cần trả về.

    Returns:
        Một list các dictionary, mỗi dictionary chứa thông tin của một
        mã nguồn tương tự (id, code, label, cwe, distance).
        Trả về list rỗng nếu có lỗi hoặc không tìm thấy.
    """
    if not all([faiss_index, original_data_df is not None, tokenizer, model, device]):
         print("Retriever components not initialized properly. Cannot retrieve.")
         return []
    if k <= 0:
        print("Warning: k must be positive.")
        return []
    if faiss_index.ntotal == 0:
         print("Warning: FAISS index is empty.")
         return []

    try:
        query_code = clean_c_cpp_code(query_code)
        
        # 1. Tạo embedding cho query_code (PHẢI GIỐNG HỆT cách tạo index)
        with torch.no_grad(): # Không cần tính gradient khi inference
            inputs = tokenizer(query_code, return_tensors="pt",
                               truncation=True, max_length=MAX_TOKEN_LENGTH,
                               padding="max_length").to(device)

            # Lấy embedding (thường là pooler_output cho CodeBERT)
            query_embedding = model(**inputs).pooler_output

            # Chuyển về định dạng numpy 2D mà FAISS yêu cầu
            query_embedding_np = query_embedding.cpu().numpy().astype('float32')
            if len(query_embedding_np.shape) == 1:
                query_embedding_np = np.expand_dims(query_embedding_np, axis=0)

        # 2. Tìm kiếm trong FAISS index
        # index.search trả về (Distances, Indices)
        # D là mảng khoảng cách (float), I là mảng chỉ số (int64)
        # Shape của cả D và I sẽ là (số lượng query, k)
        distances, indices = faiss_index.search(query_embedding_np, k)

        # 3. Xử lý kết quả
        retrieved_indices = indices[0] # Lấy các chỉ số cho query đầu tiên (và duy nhất)
        retrieved_distances = distances[0] # Lấy khoảng cách tương ứng

        results = []
        # Kiểm tra nếu index trả về -1 (không tìm thấy đủ k kết quả gần nhất)
        valid_indices_mask = retrieved_indices != -1
        retrieved_indices = retrieved_indices[valid_indices_mask]
        retrieved_distances = retrieved_distances[valid_indices_mask]

        if len(retrieved_indices) == 0:
            print("No similar code found.")
            return []

        # 4. Truy xuất dữ liệu gốc dựa trên chỉ số tìm được
        # Sử dụng .iloc vì indices trả về là vị trí dựa trên 0
        retrieved_data = original_data_df.iloc[retrieved_indices]

        # 5. Format kết quả trả về
        for i in range(len(retrieved_data)):
            # avoid the first index because it is the query itself
            if i == 0:
                continue

            data_row = retrieved_data.iloc[i]

            if data_row['vul'] == '1':
                results.append({
                    'id': data_row['id'], # Lấy ID gốc (nếu có)
                    'code': data_row['func_before'],
                    'label': data_row['vul'],
                    'cwe': data_row['CWE ID'], # Hoặc 'CWE-XXX'
                    'distance': float(retrieved_distances[i]) # Khoảng cách L2
                })

            else:
                results.append({
                    'id': data_row['id'], # Lấy ID gốc (nếu có)
                    'code': data_row['func_before'],
                    'label': data_row['vul'],
                    'cwe': 'N/A', # Không có CWE nếu không phải là mã độc hại
                    'distance': float(retrieved_distances[i]) # Khoảng cách L2
                })

        # Sắp xếp lại theo khoảng cách tăng dần (tùy chọn, FAISS thường đã trả về sắp xếp rồi)
        # results.sort(key=lambda x: x['distance'])

        return results

    except Exception as e:
        print(f"An error occurred during retrieval: {e}")
        return []

if __name__ == "__main__":
    # Chỉ chạy phần này nếu chạy file này trực tiếp để test
    print("\n--- Testing Retriever ---")
    if all([faiss_index, original_data_df is not None, tokenizer, model, device]):
        # Ví dụ một đoạn code C để test
        test_query_code = """
        void platform_unregister_drivers(struct platform_driver * const *drivers, unsigned int count) { while (count--) { pr_debug("unregistering platform driver %ps\n", drivers[count]); platform_driver_unregister(drivers[count]); } }
        """
        num_results = 5
        print(f"\nQuerying for {num_results} similar code snippets for:")
        print("```c")
        print(test_query_code)
        print("```")

        similar_codes = retrieve_similar_code(test_query_code, num_results)

        if similar_codes:
            print(f"\n--- Found {len(similar_codes)} Similar Codes ---")
            for i, result in enumerate(similar_codes):
                print(f"\n--- Result {i+1} ---")
                print(f"  ID: {result['id']}")
                print(f"  Label: {result['label']}")
                print(f"  CWE: {result['cwe']}")
                print(f"  Distance: {result['distance']:.4f}")
                print(f"  Code Snippet (first 150 chars):")
                print(result['code'])
        else:
            print("Retrieval returned no results or failed.")
    else:
        print("Retriever components failed to initialize. Cannot run test.")