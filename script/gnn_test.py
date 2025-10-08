import torch
import pandas as pd
import numpy as np
import os
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
from tqdm import tqdm
import time

# Import your functions
from main import get_dl_prediction_with_metadata, extract_code_features

def test_gnn_model(test_csv_path, start_row=0, end_row=1000, model_path="gnn_model.pth"):
    """
    Test trained GNN model on new data
    """
    print("🧪 CYBERJUTSU GNN TESTING")
    print("=" * 50)
    
    # Setup device
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    print(f"🚀 Using device: {device}")
    
    # Check model files exist
    print("🔍 Checking model files...")
    if not os.path.exists(model_path):
        print(f"❌ Model not found: {model_path}")
        return None
    
    if not os.path.exists("feature_scaler.pkl"):
        print("❌ Scaler not found: feature_scaler.pkl") 
        return None
    
    print("✅ All model files found!")
    
    # Load test data
    print(f"📖 Loading test data from {test_csv_path}")
    try:
        df = pd.read_csv(test_csv_path)
    except Exception as e:
        print(f"❌ Error loading CSV: {e}")
        return None
    
    print(f"📊 Dataset has {len(df)} total rows")
    
    # Check data bounds
    if start_row >= len(df):
        print(f"❌ Start row {start_row} exceeds dataset size")
        return None
    
    if end_row > len(df):
        print(f"⚠️  End row {end_row} exceeds dataset size, adjusting to {len(df)}")
        end_row = len(df)
    
    # Check columns exist
    required_cols = ['func_before', 'vul']
    missing_cols = [col for col in required_cols if col not in df.columns]
    if missing_cols:
        print(f"❌ Missing columns: {missing_cols}")
        print(f"Available columns: {list(df.columns)}")
        return None
    
    test_data = df.iloc[start_row:end_row]
    print(f"📊 Testing on {len(test_data)} samples (rows {start_row}-{end_row})")
    
    # Results storage
    predictions = []
    true_labels = []
    confidence_scores = []
    error_count = 0
    
    # Test loop with progress bar
    with tqdm(total=len(test_data), desc="Testing GNN", unit="sample") as pbar:
        for idx, row in test_data.iterrows():
            try:
                # Get code and true label
                code = str(row['func_before'])
                if pd.isna(row['func_before']) or code.strip() == '':
                    print(f"⚠️  Empty code at row {idx}, skipping...")
                    continue
                    
                true_label = int(row['vul'])
                
                # Get GNN prediction
                start_time = time.time()
                pred_score = get_dl_prediction_with_metadata(code, row)
                inference_time = time.time() - start_time
                
                # Convert score to binary prediction (threshold = 0.5)
                pred_label = 1 if pred_score > 0.5 else 0
                
                # Store results
                predictions.append(pred_label)
                true_labels.append(true_label)
                confidence_scores.append(pred_score)
                
                # Memory management
                if device.type == 'cuda' and len(predictions) % 100 == 0:
                    torch.cuda.empty_cache()
                
                # Update progress bar
                if len(predictions) > 0:
                    current_acc = accuracy_score(true_labels, predictions)
                    pbar.set_postfix({
                        'acc': f"{current_acc:.3f}",
                        'time': f"{inference_time:.3f}s",
                        'errors': error_count
                    })
                pbar.update(1)
                
            except Exception as e:
                error_count += 1
                print(f"❌ Error processing sample {idx}: {e}")
                pbar.update(1)
                continue
    
    if not predictions:
        print("❌ No successful predictions made!")
        return None
    
    # Calculate final metrics
    print("\n" + "=" * 50)
    print("📊 FINAL TEST RESULTS")
    print("=" * 50)
    
    accuracy = accuracy_score(true_labels, predictions)
    precision = precision_score(true_labels, predictions, zero_division=0)
    recall = recall_score(true_labels, predictions, zero_division=0)
    f1 = f1_score(true_labels, predictions, zero_division=0)
    
    print(f"✅ Accuracy: {accuracy:.4f}")
    print(f"🎯 Precision: {precision:.4f}")
    print(f"🔍 Recall: {recall:.4f}")
    print(f"⚖️  F1-Score: {f1:.4f}")
    print(f"❌ Errors: {error_count}/{len(test_data)}")
    # Add this to see what the model is actually outputting
    print(f"🔍 Confidence scores range: {min(confidence_scores):.4f} - {max(confidence_scores):.4f}")
    print(f"🔍 Mean confidence: {np.mean(confidence_scores):.4f}")

# If all scores are like 0.3-0.4, the model isn't confident about anything
    if len(set(true_labels)) > 1:
        auc = roc_auc_score(true_labels, confidence_scores)
        print(f"📈 ROC AUC: {auc:.4f}")
    else:
        print("⚠️  Only one class in test data, ROC AUC not applicable")
    
    # Label distribution
    print(f"\n📋 True labels: {np.bincount(true_labels)}")
    print(f"📋 Predictions: {np.bincount(predictions)}")
    
    return {
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'auc': auc if len(set(true_labels)) > 1 else None,
        'predictions': predictions,
        'true_labels': true_labels,
        'confidence_scores': confidence_scores,
        'error_count': error_count
    }

if __name__ == "__main__":
    # Test on different data ranges  
# Test on a mixed range that has both classes
    test_ranges = [
        (0, 1000),      # Early data might have more vulnerabilities
        (5000, 6000),   # Different section
        (10000, 11000), # Another section
    ]

    # Or find vulnerable samples specifically
    def find_vulnerable_samples(df, num_samples=500):
        vulnerable = df[df['vul'] == 1].head(num_samples)
        safe = df[df['vul'] == 0].head(num_samples)
        
        print(f"Testing {len(vulnerable)} vulnerable + {len(safe)} safe samples")
        return pd.concat([vulnerable, safe]).sample(frac=1)  # Shuffle
    
    for start, end in test_ranges:
        print(f"\n🚀 Testing range {start}-{end}")
        results = test_gnn_model(
            test_csv_path="/mnt/d/CBJS/vulnerability-detection/archive/MSR_data_cleaned.csv",
            start_row=start,
            end_row=end
        )
        
        if results:
            print(f"💯 Range {start}-{end} F1-Score: {results['f1']:.4f}")
        else:
            print(f"❌ Testing failed for range {start}-{end}")