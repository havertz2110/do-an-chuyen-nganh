import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
import argparse # Để truyền tên file CSV từ dòng lệnh

def calculate_and_print_metrics(df_results, true_label_col='true_label', pred_label_col='predicted_label_gemini', pred_score_col='confidence_gemini'):
    """
    Tính toán và in các metrics từ DataFrame kết quả.
    Chỉ xử lý các hàng có dự đoán hợp lệ (không phải -1).
    """
    # Lọc ra các dự đoán thành công (predicted_label_gemini != -1)
    df_successful = df_results[df_results[pred_label_col] != -1].copy()

    if df_successful.empty:
        print("No successful predictions found in the results file to calculate metrics.")
        return

    successful_true_labels = df_successful[true_label_col].astype(int).tolist()
    successful_pred_labels = df_successful[pred_label_col].astype(int).tolist()
    
    # Đảm bảo pred_score_col tồn tại và là số
    if pred_score_col in df_successful.columns:
        # Cố gắng chuyển đổi sang float, nếu lỗi thì bỏ qua sample đó cho AUC
        df_successful['numeric_pred_score'] = pd.to_numeric(df_successful[pred_score_col], errors='coerce')
        df_valid_scores = df_successful.dropna(subset=['numeric_pred_score'])
        successful_pred_scores = df_valid_scores['numeric_pred_score'].tolist()
        successful_true_labels_for_auc = df_valid_scores[true_label_col].astype(int).tolist()
    else:
        print(f"Warning: Prediction score column '{pred_score_col}' not found. ROC AUC will not be calculated.")
        successful_pred_scores = []
        successful_true_labels_for_auc = []


    print(f"--- PERFORMANCE METRICS (from {len(df_successful)} successful predictions) ---")

    if not successful_pred_labels or not successful_true_labels:
        print("No valid labels to calculate metrics after filtering.")
        return

    try:
        accuracy = accuracy_score(successful_true_labels, successful_pred_labels)
        precision = precision_score(successful_true_labels, successful_pred_labels, zero_division=0)
        recall = recall_score(successful_true_labels, successful_pred_labels, zero_division=0)
        f1 = f1_score(successful_true_labels, successful_pred_labels, zero_division=0)

        print(f"Accuracy: {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall: {recall:.4f}")
        print(f"F1-Score: {f1:.4f}")

        if successful_pred_scores and len(set(successful_true_labels_for_auc)) > 1:
            try:
                roc_auc = roc_auc_score(successful_true_labels_for_auc, successful_pred_scores)
                print(f"ROC AUC Score (based on '{pred_score_col}'): {roc_auc:.4f}")
            except ValueError as e_auc:
                print(f"Could not calculate ROC AUC: {e_auc}. (Data for AUC: {len(successful_true_labels_for_auc)} true, {len(successful_pred_scores)} scores)")
                # print(f"Unique true labels for AUC: {set(successful_true_labels_for_auc)}")
        elif not successful_pred_scores:
             pass # Đã cảnh báo ở trên
        else:
            print("ROC AUC Score: Not applicable (only one class present in true labels for AUC or no valid scores).")

        print("\nConfusion Matrix:")
        cm = confusion_matrix(successful_true_labels, successful_pred_labels)
        
        # Đảm bảo có đủ nhãn để tạo ma trận 2x2 hoặc xử lý trường hợp 1x1
        unique_labels = sorted(list(set(successful_true_labels + successful_pred_labels)))
        if len(unique_labels) < 2: # Chỉ có 1 class duy nhất trong cả true và pred
             if not unique_labels: # Không có dữ liệu
                 tn, fp, fn, tp = 0,0,0,0
             else: # chỉ có 1 class
                 single_class_label = unique_labels[0]
                 if single_class_label == 0: # Toàn bộ là Negative
                     tn = cm[0,0] if cm.shape == (1,1) else 0
                     fp, fn, tp = 0,0,0
                 else: # Toàn bộ là Positive
                     tp = cm[0,0] if cm.shape == (1,1) else 0
                     tn, fp, fn = 0,0,0
        elif cm.size == 4: # Ma trận 2x2 chuẩn
            tn, fp, fn, tp = cm.ravel()
        else: # Trường hợp ma trận không phải 2x2 (ví dụ, chỉ dự đoán 1 class)
            # Cần logic phức tạp hơn để map vào tn, fp, fn, tp dựa trên `labels` của `confusion_matrix`
            # Hoặc đơn giản là in ma trận và người dùng tự diễn giải nếu không chuẩn 2x2
            print(cm)
            print("(Confusion matrix is not 2x2, manual interpretation of TN/FP/FN/TP needed based on actual classes)")
            # Gán mặc định để không gây lỗi nếu không có đủ
            tn,fp,fn,tp = 0,0,0,0
            # Thử lấy từ ma trận nếu có thể, giả sử class 0 là Negative, class 1 là Positive
            if 0 in unique_labels and 1 in unique_labels:
                # Điều này vẫn phức tạp vì thứ tự trong `unique_labels` có thể không khớp với cm.
                # Tạm bỏ qua logic phức tạp này, dựa vào ravel nếu cm.size == 4.
                pass


        print(f"  True Positives (TP) [Predicted Vul, Actual Vul]: {tp}")
        print(f"  True Negatives (TN) [Predicted Clean, Actual Clean]: {tn}")
        print(f"  False Positives (FP) / Type I Error [Predicted Vul, Actual Clean]: {fp}")
        print(f"  False Negatives (FN) / Type II Error [Predicted Clean, Actual Vul]: {fn}")

    except Exception as e_metrics:
        print(f"An error occurred during metric calculation: {e_metrics}")

def main():
    parser = argparse.ArgumentParser(description="Calculate performance metrics from a LMM results CSV file.")
    parser.add_argument("csv_filepath", type=str, help="Path to the CSV file containing Gemini prediction results.")
    parser.add_argument("--true_col", type=str, default="true_label", help="Name of the column for true labels.")
    parser.add_argument("--pred_col", type=str, default="predicted_label_llm", help="Name of the column for predicted labels.")
    parser.add_argument("--score_col", type=str, default="confidence_llm", help="Name of the column for prediction scores/confidences (used for ROC AUC).")

    args = parser.parse_args()

    try:
        print(f"Loading results from: {args.csv_filepath}")
        df_results = pd.read_csv(args.csv_filepath)
        print(f"Successfully loaded {len(df_results)} rows.")

        # In ra một vài dòng đầu để kiểm tra
        # print("\nFirst 5 rows of the loaded data:")
        # print(df_results.head())

        calculate_and_print_metrics(df_results, 
                                    true_label_col=args.true_col, 
                                    pred_label_col=args.pred_col, 
                                    pred_score_col=args.score_col)

    except FileNotFoundError:
        print(f"Error: CSV file not found at {args.csv_filepath}")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    main()