import pandas as pd
import torch
from transformers import AutoTokenizer, AutoModel
import numpy as np
import re
from tqdm import tqdm # Thư viện để hiển thị thanh tiến trình đẹp mắt
import math
import os

# --- CONFIGURATION ---
# Đường dẫn đến file dữ liệu đã xử lý (ví dụ: CSV với cột 'id', 'function_code')
DATA_FILE = "data/BigVul.csv" # <<< THAY ĐỔI THEO TÊN FILE CỦA BẠN
# Cột chứa ID duy nhất của hàm
ID_COLUMN = "id" # <<< THAY ĐỔI NẾU TÊN CỘT KHÁC
# Cột chứa mã nguồn của hàm
CODE_COLUMN = "func_before" # <<< THAY ĐỔI NẾU TÊN CỘT KHÁC

# Tên model embedding trên Hugging Face
EMBEDDING_MODEL_NAME = "microsoft/codebert-base"
# Kích thước batch xử lý (điều chỉnh dựa trên bộ nhớ GPU/CPU của bạn)
BATCH_SIZE = 32
# Độ dài tối đa của chuỗi input cho tokenizer
MAX_LENGTH = 512

# Đường dẫn file output
OUTPUT_EMBEDDINGS_FILE = "output/function_embeddings.npy"
OUTPUT_IDS_FILE = "output/function_ids.npy"

# Kiểm tra và sử dụng GPU nếu có
DEVICE = "cuda" if torch.cuda.is_available() else "cpu"
print(f"Using device: {DEVICE}")

# --- FUNCTIONS ---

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

def generate_embeddings(df, tokenizer, model, batch_size=32, max_length=512, device="cpu"):
    """Tạo embeddings cho mã nguồn trong DataFrame theo batch."""
    all_embeddings = []
    all_ids = df[ID_COLUMN].tolist() # Lấy toàn bộ ID trước

    # Đảm bảo model và batch lên đúng device
    model.to(device)
    model.eval() # Chuyển sang chế độ đánh giá

    num_batches = math.ceil(len(df) / batch_size)

    print(f"Starting embedding generation for {len(df)} functions in {num_batches} batches...")

    with torch.no_grad(): # Không cần tính gradient khi chỉ inference
        for i in tqdm(range(num_batches), desc="Generating Embeddings"):
            start_idx = i * batch_size
            end_idx = min((i + 1) * batch_size, len(df))
            batch_df = df.iloc[start_idx:end_idx]

            # Lấy và làm sạch code của batch
            codes_raw = batch_df[CODE_COLUMN].tolist()
            cleaned_codes = [clean_c_cpp_code(code) for code in codes_raw]

            # Kiểm tra nếu có code rỗng sau khi làm sạch (ít khả năng nhưng nên có)
            # Giữ nguyên kích thước batch bằng cách thay thế bằng chuỗi đặc biệt hoặc code rỗng
            # Ở đây tạm thời giữ nguyên, tokenizer sẽ xử lý
            # Hoặc bạn có thể lọc ra trước và lưu index để map lại sau

            # Tokenize batch
            inputs = tokenizer(
                cleaned_codes,
                return_tensors="pt",
                padding="max_length", # Pad đến max_length
                truncation=True,      # Cắt nếu dài hơn max_length
                max_length=max_length
            ).to(device)

            # Lấy embeddings
            # pooler_output thường đại diện cho embedding của cả chuỗi ([CLS] token sau xử lý)
            outputs = model(**inputs)
            batch_embeddings = outputs.pooler_output

            # Chuyển về CPU và numpy
            batch_embeddings_np = batch_embeddings.cpu().numpy()
            all_embeddings.append(batch_embeddings_np)

    # Nối các batch embeddings lại
    final_embeddings = np.concatenate(all_embeddings, axis=0)
    return final_embeddings, all_ids

# --- MAIN EXECUTION ---

if __name__ == "__main__":
    print(f"Loading data from: {DATA_FILE}")
    if not os.path.exists(DATA_FILE):
        print(f"Error: Data file not found at {DATA_FILE}")
        exit()

    try:
        # Đọc dữ liệu, đảm bảo code được đọc là string
        df = pd.read_csv(DATA_FILE, dtype={CODE_COLUMN: str})
        print(f"Loaded {len(df)} rows.")

        # Kiểm tra các cột cần thiết
        if ID_COLUMN not in df.columns:
             print(f"Error: ID column '{ID_COLUMN}' not found in the data.")
             exit()
        if CODE_COLUMN not in df.columns:
             print(f"Error: Code column '{CODE_COLUMN}' not found in the data.")
             exit()

        # Loại bỏ các hàng có code rỗng hoặc NaN trước khi xử lý
        df = df.dropna(subset=[CODE_COLUMN])
        df = df[df[CODE_COLUMN].str.strip() != '']
        print(f"Processing {len(df)} rows after removing empty codes.")

        if len(df) == 0:
            print("No valid code found to process. Exiting.")
            exit()

    except Exception as e:
        print(f"Error reading or processing data file: {e}")
        exit()

    print(f"Loading tokenizer and model: {EMBEDDING_MODEL_NAME}")
    try:
        tokenizer = AutoTokenizer.from_pretrained(EMBEDDING_MODEL_NAME)
        model = AutoModel.from_pretrained(EMBEDDING_MODEL_NAME)
    except Exception as e:
        print(f"Error loading model or tokenizer: {e}")
        exit()

    # Tạo embeddings
    embeddings, function_ids = generate_embeddings(
        df, tokenizer, model,
        batch_size=BATCH_SIZE,
        max_length=MAX_LENGTH,
        device=DEVICE
    )

    print(f"Generated embeddings shape: {embeddings.shape}")
    print(f"Number of IDs: {len(function_ids)}")

    # Lưu kết quả
    try:
        print(f"Saving embeddings to: {OUTPUT_EMBEDDINGS_FILE}")
        np.save(OUTPUT_EMBEDDINGS_FILE, embeddings)

        print(f"Saving corresponding IDs to: {OUTPUT_IDS_FILE}")
        # Lưu ID dưới dạng numpy array để dễ dàng load cùng embeddings
        np.save(OUTPUT_IDS_FILE, np.array(function_ids))

        print("Embeddings and IDs saved successfully.")
    except Exception as e:
        print(f"Error saving output files: {e}")