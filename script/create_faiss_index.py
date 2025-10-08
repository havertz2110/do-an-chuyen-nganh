import faiss
import numpy as np
import os

# --- Configuration ---
EMBEDDINGS_FILE = "output/function_embeddings.npy" # File input chứa embeddings
INDEX_OUTPUT_FILE = "output/functions.index"     # File index FAISS sẽ được tạo

# --- Main Indexing Logic ---
if __name__ == "__main__":
    print(f"Loading embeddings from: {EMBEDDINGS_FILE}")
    if not os.path.exists(EMBEDDINGS_FILE):
        print(f"Error: Embeddings file not found at {EMBEDDINGS_FILE}")
        exit(1)

    try:
        # Tải embeddings từ file .npy
        embeddings = np.load(EMBEDDINGS_FILE).astype('float32') # FAISS thường yêu cầu float32
        print(f"Embeddings loaded. Shape: {embeddings.shape}")

        if len(embeddings.shape) != 2 or embeddings.shape[0] == 0:
            print("Error: Embeddings array should be 2D and non-empty.")
            exit(1)

        # Lấy chiều (dimensionality) của vector embedding
        dimension = embeddings.shape[1]
        print(f"Embedding dimension: {dimension}")

        # Chọn loại index FAISS
        # IndexFlatL2: Tìm kiếm Brute-force dùng khoảng cách L2 (Euclidean). Đơn giản, chính xác,
        # phù hợp cho dataset không quá khổng lồ (ví dụ: dưới 1 triệu vectors).
        # Các lựa chọn khác (như IndexIVFFlat) nhanh hơn cho dataset lớn nhưng cần bước 'train'.
        print("Creating FAISS index (IndexFlatL2)...")
        index = faiss.IndexFlatL2(dimension)

        # Kiểm tra xem index có được train chưa (IndexFlatL2 không cần train)
        if index.is_trained:
            print("Index is trained.")
        else:
            # Một số loại index cần train (vd: IndexIVFFlat), nhưng IndexFlatL2 thì không.
            # Nếu dùng loại index cần train, bạn sẽ gọi index.train(embeddings) ở đây.
            print("Index does not require training (as expected for IndexFlatL2).")

        # Thêm các vector embeddings vào index
        print("Adding embeddings to the index...")
        index.add(embeddings)

        # In thông tin về index
        print(f"Total vectors in index: {index.ntotal}")

        # Lưu index vào file
        print(f"Saving index to: {INDEX_OUTPUT_FILE}")
        faiss.write_index(index, INDEX_OUTPUT_FILE)

        print("FAISS index created and saved successfully!")

    except Exception as e:
        print(f"An error occurred during index creation: {e}")
        exit(1)