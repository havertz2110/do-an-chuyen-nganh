import os
import subprocess
import json
import pandas as pd
import tempfile
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
import time
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv
from torch_geometric.data import Data
import numpy as np
from sklearn.preprocessing import StandardScaler
import pickle

# torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cpu
from rag_retriever import retrieve_similar_code
# from dl_module import get_dl_prediction
from cot_library_project import get_project_cot_guidance
from build_prompt import build_prompt 
from build_prompt import call_llm

# --- CONFIGURATION ---
# GCP_PROJECT_ID = "your-gcp-project-id" # Thay bằng Project ID của bạn
# GCP_LOCATION = "us-central1"      # Thay bằng khu vực bạn dùng
RAG_K = 4                         # Số lượng ví dụ RAG cần lấy
# TARGET_CODE_FILE = "path/to/your/code.c" # Đường dẫn file code cần test
INPUT_CSV_FILE = "/mnt/d/CBJS/vulnerability-detection/archive/MSR_data_cleaned.csv" # Đường dẫn file CSV chứa code
CODE_COLUMN_NAME = "func_before"      # Tên cột chứa code trong CSV
LABEL_COLUMN_NAME = "vul"               # Tên cột chứa nhãn (0 hoặc 1)
CSV_START_ROW = 17209                   # Dòng bắt đầu đọc trong CSV (0-indexed)
CSV_END_ROW = 18710                     # Dòng kết thúc đọc trong CSV (độc quyền)

USE_RAG = False # Giả sử bạn vẫn muốn dùng RAG cho ICL
USE_DL_MODULE = False # Tắt Module Deep Learning
USE_COT = True # Chain-of-Thought


def run_cppcheck(code_string: str) -> dict:
    results = {"warnings": [], "cwes": set(), "errors": 0, "style": 0, "performance": 0, "portability": 0, "information": 0}
    cppcheck_output_file = "cppcheck_results.xml" # Cppcheck output ra XML dễ parse hơn

    try:
        # Lưu code vào file tạm
        with tempfile.NamedTemporaryFile(mode="w", suffix=".cpp", delete=False, encoding='utf-8') as tmp_file:
            tmp_file_path = tmp_file.name
            tmp_file.write(code_string)

        # Chạy Cppcheck với output XML
        # --enable=all: bật tất cả các kiểm tra (có thể quá nhiều, tùy chỉnh nếu cần)
        # --xml: output dưới dạng XML
        # --error-exitcode=0: không thoát với lỗi nếu không có lỗi cú pháp nghiêm trọng
        command = [
            'cppcheck',
            '--enable=all', # Bật các nhóm kiểm tra cơ bản
            '--xml',
            '--error-exitcode=0',
            tmp_file_path
        ]
        print(f"Running Cppcheck command: {' '.join(command)}")
        process = subprocess.run(command, capture_output=True, text=True, encoding='utf-8')

        # Parse XML output (cần thư viện xml.etree.ElementTree)
        import xml.etree.ElementTree as ET
        if process.stderr: # Cppcheck thường ghi kết quả vào stderr khi dùng --xml
            try:
                root = ET.fromstring(process.stderr)
                for error_element in root.findall(".//error"):
                    error_details = {
                        "id": error_element.get("id"),
                        "severity": error_element.get("severity"),
                        "msg": error_element.get("msg"),
                        "verbose": error_element.get("verbose"),
                        "cwe": error_element.get("cwe")
                        # Thêm các thông tin khác nếu cần, ví dụ 'file', 'line'
                    }
                    location_element = error_element.find("location")
                    if location_element is not None:
                        error_details["file"] = location_element.get("file")
                        error_details["line"] = location_element.get("line")
                    parsed_errors.append(error_details)

            except ET.ParseError as e_xml:
                print(f"Cppcheck XML Parse Error: {e_xml}")
                print(f"Cppcheck stderr was: {process.stderr}")
        else:
            print("Cppcheck: No output to stderr.")

    except FileNotFoundError:
        print("Error: cppcheck command not found. Is it installed and in PATH?")
        # Ghi nhận lỗi này là 1 cảnh báo đặc biệt
        # parsed_errors["warnings"].append("FATAL_ERROR: cppcheck_not_found")
    except Exception as e:
        print(f"Error running Cppcheck: {e}")
        # parsed_errors["warnings"].append(f"FATAL_ERROR: cppcheck_exception_{type(e).__name__}")
    # finally:
    #     if 'tmp_file_path' in locals() and os.path.exists(tmp_file_path):
    #         os.remove(tmp_file_path) # Dọn file tạm

    # parsed_errors["cwes"] = list(parsed_errors["cwes"])
    return parsed_errors

class SimpleGNN(nn.Module):
    def __init__(self, num_features, hidden_size, num_classes):
        super(SimpleGNN, self).__init__()
        self.conv1 = GCNConv(num_features, hidden_size)
        self.conv2 = GCNConv(hidden_size, num_classes)

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.conv2(x, edge_index)
        return x
def extract_code_features(code_string, metadata=None):
    """
    Extract comprehensive features from code string and metadata for GNN
    
    Args:
        code_string (str): Source code
        metadata (dict): Additional metadata from CSV (CVE, CWE, complexity, etc.)
    
    Returns:
        list: Feature vector
    """
    features = []
    
    # === CODE STRUCTURE FEATURES ===
    lines = code_string.split('\n')
    non_empty_lines = [line for line in lines if line.strip()]
    
    # Basic metrics
    features.append(len(lines))  # Total lines
    features.append(len(non_empty_lines))  # Non-empty lines
    features.append(len(code_string))  # Total characters
    features.append(len(code_string.split()))  # Word count
    
    # Code complexity indicators
    features.append(code_string.count('{'))  # Opening braces
    features.append(code_string.count('}'))  # Closing braces
    features.append(code_string.count('('))  # Function calls/conditions
    features.append(code_string.count(')'))  # 
    features.append(code_string.count(';'))  # Statements
    
    # Control flow complexity
    features.append(code_string.count('if'))  # Conditional statements
    features.append(code_string.count('else'))  # Else statements
    features.append(code_string.count('for'))  # For loops
    features.append(code_string.count('while'))  # While loops
    features.append(code_string.count('switch'))  # Switch statements
    features.append(code_string.count('case'))  # Case statements
    features.append(code_string.count('return'))  # Return statements
    features.append(code_string.count('break'))  # Break statements
    features.append(code_string.count('continue'))  # Continue statements
    
    # === VULNERABILITY-PRONE PATTERNS ===
    # Memory management
    features.append(code_string.count('malloc'))  # Memory allocation
    features.append(code_string.count('calloc'))  # Zero-initialized allocation
    features.append(code_string.count('realloc'))  # Memory reallocation
    features.append(code_string.count('free'))  # Memory deallocation
    features.append(code_string.count('alloca'))  # Stack allocation
    
    # String functions (risky)
    features.append(code_string.count('strcpy'))  # String copy
    features.append(code_string.count('strcat'))  # String concatenation
    features.append(code_string.count('sprintf'))  # Formatted string
    features.append(code_string.count('gets'))  # Gets function (very risky)
    features.append(code_string.count('scanf'))  # Input function
    features.append(code_string.count('strncpy'))  # Safe string copy
    features.append(code_string.count('snprintf'))  # Safe formatted string
    
    # Pointer operations
    features.append(code_string.count('*'))  # Pointer dereference
    features.append(code_string.count('&'))  # Address operator
    features.append(code_string.count('->'))  # Pointer member access
    features.append(code_string.count('NULL'))  # NULL checks
    
    # Array operations
    features.append(code_string.count('['))  # Array access
    features.append(code_string.count(']'))  # 
    
    # File operations
    features.append(code_string.count('fopen'))  # File operations
    features.append(code_string.count('fclose'))  # 
    features.append(code_string.count('fread'))  # 
    features.append(code_string.count('fwrite'))  # 
    
    # Network/system calls
    features.append(code_string.count('socket'))  # Network operations
    features.append(code_string.count('bind'))  # 
    features.append(code_string.count('listen'))  # 
    features.append(code_string.count('accept'))  # 
    features.append(code_string.count('system'))  # System calls
    features.append(code_string.count('exec'))  # Process execution
    
    # === METADATA FEATURES ===
    if metadata:
        # CWE ID encoding (common CWE categories)
        cwe_categories = {
            'CWE-20': 1,   # Input validation
            'CWE-79': 2,   # XSS
            'CWE-89': 3,   # SQL injection
            'CWE-119': 4,  # Buffer overflow
            'CWE-120': 5,  # Buffer copy without checking size
            'CWE-125': 6,  # Out-of-bounds read
            'CWE-190': 7,  # Integer overflow
            'CWE-200': 8,  # Information exposure
            'CWE-264': 9,  # Permissions/access control
            'CWE-362': 10, # Race condition
            'CWE-416': 11, # Use after free
            'CWE-476': 12, # NULL pointer dereference
            'CWE-787': 13, # Out-of-bounds write
        }
        
        cwe_id = metadata.get('CWE ID', 'Unknown')
        features.append(cwe_categories.get(cwe_id, 0))  # CWE category
        
        # Complexity encoding
        complexity_map = {'Low': 1, 'Medium': 2, 'High': 3}
        complexity = metadata.get('Complexity', 'Medium')
        features.append(complexity_map.get(complexity, 2))
        
        # Impact metrics
        impact_map = {'None': 0, 'Partial': 1, 'Complete': 2}
        confidentiality = metadata.get('Confidentiality', 'Partial')
        availability = metadata.get('Availability', 'Partial')
        features.append(impact_map.get(confidentiality, 1))
        features.append(impact_map.get(availability, 1))
        
        # Authentication required
        auth_map = {'Single system': 1, 'Multiple systems': 2, 'None required': 0}
        auth = metadata.get('Authentication Required', 'Single system')
        features.append(auth_map.get(auth, 1))
        
        # Language (mostly C, but can extend)
        lang_map = {'C': 1, 'C++': 2, 'Java': 3, 'Python': 4}
        lang = metadata.get('lang', 'C')
        features.append(lang_map.get(lang, 1))
        
    else:
        # Default metadata features if not provided
        features.extend([0, 2, 1, 1, 1, 1])  # Default values
    
    # === DERIVED FEATURES ===
    # Ratios and normalized metrics
    total_lines = len(lines) if len(lines) > 0 else 1
    features.append(len(non_empty_lines) / total_lines)  # Code density
    
    total_chars = len(code_string) if len(code_string) > 0 else 1
    features.append(code_string.count('\n') / total_chars)  # Line density
    
    # Function complexity indicators
    brace_count = code_string.count('{')
    features.append(brace_count / total_lines if total_lines > 0 else 0)  # Block density
    
    # Risk indicators
    risky_functions = ['strcpy', 'strcat', 'sprintf', 'gets', 'scanf']
    risky_count = sum(code_string.count(func) for func in risky_functions)
    features.append(risky_count)  # Total risky function calls
    
    safe_functions = ['strncpy', 'strncat', 'snprintf']
    safe_count = sum(code_string.count(func) for func in safe_functions)
    features.append(safe_count)  # Total safe function calls
    
    # Memory management balance
    alloc_count = code_string.count('malloc') + code_string.count('calloc')
    free_count = code_string.count('free')
    features.append(alloc_count - free_count)  # Memory leak indicator
    
    # Pointer usage intensity
    pointer_ops = code_string.count('*') + code_string.count('->') + code_string.count('&')
    features.append(pointer_ops / total_lines if total_lines > 0 else 0)
    
    return features

def create_graph_data(code_features, edge_connections=None):
    """
    Create graph data structure for GNN
    For single code sample, we'll create a simple graph structure
    """
    # Convert features to tensor
    x = torch.tensor([code_features], dtype=torch.float)
    
    # Create simple edge structure (self-loop for single node)
    if edge_connections is None:
        edge_index = torch.tensor([[0], [0]], dtype=torch.long)
    else:
        edge_index = torch.tensor(edge_connections, dtype=torch.long)
    
    # Create Data object
    data = Data(x=x, edge_index=edge_index)
    return data

def get_dl_prediction_gnn(target_code, metadata=None, model_path="gnn_model.pth", scaler_path="feature_scaler.pkl"):
    """
    Get vulnerability prediction using trained GNN model
    
    Args:
        target_code (str): Source code to analyze
        metadata (dict): Metadata from CSV (CWE, complexity, etc.)
        model_path (str): Path to saved GNN model
        scaler_path (str): Path to saved feature scaler
    
    Returns:
        float: Vulnerability probability score (0-1)
    """
    try:
        # Set device
        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Extract features from code and metadata
        code_features = extract_code_features(target_code, metadata)
        
        # Load scaler if exists, otherwise create and fit
        try:
            with open(scaler_path, 'rb') as f:
                scaler = pickle.load(f)
        except FileNotFoundError:
            print(f"Scaler not found at {scaler_path}, using standard scaling")
            scaler = StandardScaler()
            # For demo purposes, fit on current features (in practice, should use training data)
            scaler.fit([code_features])
        
        # Scale features
        scaled_features = scaler.transform([code_features])[0]
        
        # Create graph data
        data = create_graph_data(scaled_features.tolist())
        data = data.to(device)
        
        # Load model
        try:
            # Model parameters (should match training configuration)
            num_features = len(scaled_features)
            hidden_size = 64
            num_classes = 2  # Binary classification: vulnerable vs not vulnerable
            
            model = SimpleGNN(num_features, hidden_size, num_classes).to(device)
            model.load_state_dict(torch.load(model_path, map_location=device))
            model.eval()
            
        except FileNotFoundError:
            print(f"Model not found at {model_path}. Creating new model with random weights.")
            print("Warning: This will give random predictions!")
            
            num_features = len(scaled_features)
            hidden_size = 64
            num_classes = 2
            
            model = SimpleGNN(num_features, hidden_size, num_classes).to(device)
            model.eval()
        
        # Make prediction
        with torch.no_grad():
            output = model(data.x, data.edge_index)
            # Apply softmax to get probabilities
            probabilities = F.softmax(output, dim=1)
            # Return probability of being vulnerable (index 1)
            vulnerability_score = probabilities[0][1].item()
        
        return vulnerability_score
        
    except Exception as e:
        print(f"Error in GNN prediction: {e}")
        return 0.5  # Default neutral score

def train_gnn_model(training_data_path, model_save_path="gnn_model.pth", scaler_save_path="feature_scaler.pkl"):
    """
    Train GNN model using CSV data with metadata
    
    Args:
        training_data_path (str): Path to training CSV file
        model_save_path (str): Where to save trained model
        scaler_save_path (str): Where to save feature scaler
    """
    try:
        import pandas as pd
        from sklearn.model_selection import train_test_split
        torch.cuda.empty_cache()  # Clear cache before training
        batch_size = 512  # Start with this, increase if you have headroom
        # Load training data
        df = pd.read_csv(training_data_path)
        
        # Extract features for all samples
        all_features = []
        labels = []
        
        print("Extracting features from dataset...")
        for idx, row in df.iterrows():
            if idx % 1000 == 0:
                print(f"Processing sample {idx}...")
                
            # Get code (try different column names)
            code_column = None
            for col in ['vul_func_with_fix', 'func_before', 'code', 'function_code']:
                if col in row and pd.notna(row[col]):
                    code_column = col
                    break
            
            if code_column is None:
                continue
                
            code = str(row[code_column])
            
            # Extract metadata
            metadata = {
                'CWE ID': row.get('CWE ID', 'Unknown'),
                'Complexity': row.get('Complexity', 'Medium'),
                'Confidentiality': row.get('Confidentiality', 'Partial'),
                'Availability': row.get('Availability', 'Partial'),
                'Authentication Required': row.get('Authentication Required', 'Single system'),
                'lang': row.get('lang', 'C')
            }
            
            # Extract features
            features = extract_code_features(code, metadata)
            all_features.append(features)
            
            # Get label
            label = int(row.get('vul', 0))
            labels.append(label)
        
        print(f"Extracted features from {len(all_features)} samples")
        
        # Convert to numpy arrays
        X = np.array(all_features)
        y = np.array(labels)
        
        print(f"Feature matrix shape: {X.shape}")
        print(f"Label distribution: {np.bincount(y)}")
        
        # Scale features
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        # Save scaler
        with open(scaler_save_path, 'wb') as f:
            pickle.dump(scaler, f)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42, stratify=y)
        
        print(f"Training set: {X_train.shape[0]} samples")
        print(f"Test set: {X_test.shape[0]} samples")
        
        # Create graph structure for GNN
        num_samples = len(X_train)
        edge_list = []
        
        # Create connections based on similarity (simplified approach)
        print("Creating graph structure...")
        
        # Self-loops for all nodes
        for i in range(num_samples):
            edge_list.append([i, i])
        
        # Connect samples with similar features
        # This is a simplified approach - you might want to use more sophisticated similarity metrics
        from sklearn.metrics.pairwise import cosine_similarity
        from tqdm import tqdm
        
        # Calculate similarities for a subset to avoid memory issues
        batch_size = min(1000, num_samples)
        similarity_threshold = 0.8
        
        print(f"🔗 Building graph connections for {num_samples:,} samples...")
        print(f"📦 Using batch size: {batch_size}")
        print(f"🎯 Similarity threshold: {similarity_threshold}")
        
        # Progress bar for batches
        batch_count = (num_samples + batch_size - 1) // batch_size
        with tqdm(total=batch_count, desc="Processing batches", unit="batch") as pbar_batch:
            
            for i in range(0, num_samples, batch_size):
                end_i = min(i + batch_size, num_samples)
                batch_size_actual = end_i - i
                
                # Progress bar for samples within batch
                with tqdm(total=batch_size_actual, 
                         desc=f"Batch {i//batch_size + 1}/{batch_count}", 
                         unit="sample", 
                         leave=False) as pbar_sample:
                    
                    for j in range(i, end_i):
                        # Connect to k nearest neighbors
                        similarities = cosine_similarity([X_train[j]], X_train)[0]
                        top_k_indices = np.argsort(similarities)[-6:]  # Top 5 + self
                        
                        # Progress bar for connections (optional, might be too much)
                        for k in top_k_indices:
                            if k != j and similarities[k] > similarity_threshold:
                                edge_list.append([j, k])
                                edge_list.append([k, j])  # Undirected graph
                        
                        pbar_sample.update(1)
                        
                        # Optional: Show some stats every 100 samples
                        if (j - i + 1) % 100 == 0:
                            current_edges = len(edge_list)
                            pbar_sample.set_postfix({
                                'edges': current_edges,
                                'density': f"{current_edges/(j+1):.1f}"
                            })
                
                pbar_batch.update(1)
                pbar_batch.set_postfix({
                    'total_edges': len(edge_list),
                    'avg_degree': f"{len(edge_list)/max(1,end_i):.1f}"
                })
        
        print(f"✅ Graph creation complete!")
        print(f"📊 Total edges before deduplication: {len(edge_list):,}")
        
        # Remove duplicates and create edge index
        print("🔄 Removing duplicate edges...")
        with tqdm(desc="Deduplicating edges", unit="edge") as pbar_dedup:
            edge_set = set()
            for edge in edge_list:
                edge_set.add(tuple(edge))
                if len(edge_set) % 10000 == 0:
                    pbar_dedup.update(10000)
            
            pbar_dedup.update(len(edge_list) % 10000)
        
        edge_index = torch.tensor(list(edge_set), dtype=torch.long).t().contiguous()
        
        print(f"✅ Final graph: {edge_index.shape[1]:,} unique edges")
        print(f"📈 Average degree: {edge_index.shape[1]*2/num_samples:.2f}")
        
        print(f"Created graph with {edge_index.shape[1]} edges")
        
        # Convert to tensors
        X_train_tensor = torch.tensor(X_train, dtype=torch.float)
        y_train_tensor = torch.tensor(y_train, dtype=torch.long)
        X_test_tensor = torch.tensor(X_test, dtype=torch.float)
        y_test_tensor = torch.tensor(y_test, dtype=torch.long)
        
        # Create model
        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        print(f"Using device: {device}")
        
        num_features = X_train.shape[1]
        hidden_size = 128  # Increased hidden size
        num_classes = 2
        
        model = SimpleGNN(num_features, hidden_size, num_classes).to(device)
        
        # Use weighted loss for imbalanced dataset
        class_counts = np.bincount(y_train)
        class_weights = len(y_train) / (2 * class_counts)
        class_weights = torch.tensor(class_weights, dtype=torch.float).to(device)
        
        criterion = nn.CrossEntropyLoss(weight=class_weights)
        optimizer = torch.optim.Adam(model.parameters(), lr=0.001, weight_decay=1e-5)
        scheduler = torch.optim.lr_scheduler.StepLR(optimizer, step_size=50, gamma=0.5)
        
        # Move data to device
        X_train_tensor = X_train_tensor.to(device)
        y_train_tensor = y_train_tensor.to(device)
        edge_index = edge_index.to(device)
        
        # Training loop
        model.train()
        best_loss = float('inf')
        patience = 20
        patience_counter = 0
        
        print("Starting training...")
        for epoch in range(200):
            optimizer.zero_grad()
            output = model(X_train_tensor, edge_index)
            loss = criterion(output, y_train_tensor)
            loss.backward()
            optimizer.step()
            scheduler.step()
            
            if loss.item() < best_loss:
                best_loss = loss.item()
                patience_counter = 0
                # Save best model
                torch.save(model.state_dict(), model_save_path)
            else:
                patience_counter += 1
            
            if epoch % 20 == 0:
                # Calculate accuracy
                with torch.no_grad():
                    model.eval()
                    predictions = model(X_train_tensor, edge_index)
                    predicted = predictions.argmax(dim=1)
                    accuracy = (predicted == y_train_tensor).float().mean()
                    model.train()
                
                print(f'Epoch {epoch}, Loss: {loss.item():.4f}, Accuracy: {accuracy:.4f}, LR: {optimizer.param_groups[0]["lr"]:.6f}')
            
            if patience_counter >= patience:
                print(f"Early stopping at epoch {epoch}")
                break
        
        # Final evaluation
        model.load_state_dict(torch.load(model_save_path))
        model.eval()
        
        # Test on training data (for graph structure)
        with torch.no_grad():
            train_output = model(X_train_tensor, edge_index)
            train_pred = train_output.argmax(dim=1)
            train_accuracy = (train_pred == y_train_tensor).float().mean()
        
        print(f"Final training accuracy: {train_accuracy:.4f}")
        print(f"Model saved to {model_save_path}")
        print(f"Scaler saved to {scaler_save_path}")
        
        return model
        
    except Exception as e:
        print(f"Error training GNN model: {e}")
        import traceback
        traceback.print_exc()
        return None

# Update the original function to work with current row data
def get_dl_prediction_with_metadata(target_code, row_data=None):
    """
    Updated version that uses metadata from current row
    
    Args:
        target_code (str): Source code to analyze
        row_data (pandas.Series): Current row from CSV with metadata
    
    Returns:
        float: Vulnerability probability score (0-1)
    """
    try:
        metadata = None
        if row_data is not None:
            metadata = {
                'CWE ID': row_data.get('CWE ID', 'Unknown'),
                'Complexity': row_data.get('Complexity', 'Medium'),
                'Confidentiality': row_data.get('Confidentiality', 'Partial'),
                'Availability': row_data.get('Availability', 'Partial'),
                'Authentication Required': row_data.get('Authentication Required', 'Single system'),
                'lang': row_data.get('lang', 'C')
            }
        
        prediction_score = get_dl_prediction_gnn(target_code, metadata)
        return prediction_score
    except Exception as e:
        print(f"Error in GNN prediction: {e}")
        return 0.5



        
def main():
    start_time_total = time.time()
    # --- Khởi tạo các thành phần dùng chung ---

    # 1. Load Target Code
    # try:
    #     with open(TARGET_CODE_FILE, 'r') as f:
    #         target_code = f.read()
    # except FileNotFoundError:
        # print(f"Error: Target code file not found: {TARGET_CODE_FILE}")
    #     return

    print(f"Reading data from CSV: {INPUT_CSV_FILE}")
    data = pd.read_csv(INPUT_CSV_FILE)
    df_input = pd.read_csv(INPUT_CSV_FILE, skiprows=lambda x: x > 0 and (x < CSV_START_ROW +1 or x > CSV_END_ROW),
                               usecols=[CODE_COLUMN_NAME, LABEL_COLUMN_NAME])
    
    print(data['vul'][CSV_START_ROW:CSV_END_ROW].value_counts())

    all_true_labels = [] # Lưu trữ nhãn thực tế
    all_pred_labels = [] # Lưu trữ nhãn dự đoán từ LLM
    all_pred_scores = [] # Lưu trữ confidence scores từ Gemini

    results_output = [] # Để lưu kết quả chi tiết cho từng sample

    for index, row in df_input.iterrows():
        processing_idx = CSV_START_ROW + index # Index thực tế trong file CSV gốc
        print(f"\n--- Processing Code Sample #{processing_idx} ---")
        target_code = str(row[CODE_COLUMN_NAME])
        true_label = int(row[LABEL_COLUMN_NAME])
        full_row = data.iloc[processing_idx] if processing_idx < len(data) else row
        all_true_labels.append(true_label)

        # 1. Static Analysis
        start_time_sat = time.time()
        print("Running Static Analysis (Cppcheck)...")
        sat_results = run_cppcheck(target_code)
        sat_results_summary = {
            "warnings": [e.get("verbose", e.get("msg", "Unknown Cppcheck warning")) # Lấy verbose, fallback về msg
                         for e in sat_results if e], # Đảm bảo e không None
            "cwes": list(set(e["cwe"] for e in sat_results if e and e.get("cwe"))) # Lấy CWE nếu có
        }

        num_cppcheck_errors_type = 0 # Đếm lỗi có severity 'error'
        for err_detail in sat_results:
            if err_detail and err_detail.get("severity") == "error":
                num_cppcheck_errors_type += 1
        
        # Tổng số cảnh báo là độ dài của list các lỗi mà Cppcheck trả về
        total_cppcheck_warnings_count = len(sat_results)


        # print(f"Cppcheck Results: {json.dumps(sat_results, indent=2, ensure_ascii=False)}")
        time_sat = time.time() - start_time_sat

        # 2. RAG Retrieval
        retrieved_examples = []
        time_rag = 0
        if USE_RAG:
            start_time_rag = time.time()
            print("Running RAG Retrieval...")
            retrieved_examples = retrieve_similar_code(target_code, RAG_K) # Thay thế bằng hàm RAG của bạn

            if retrieved_examples:
                print(f"Retrieved {len(retrieved_examples)} examples.")
                # (Optional) In ra vài thông tin cơ bản về kết quả RAG
                # for i, ex in enumerate(retrieved_examples):
                    # print(f"  Ex {i+1}: Label={ex.get('label')}, CWE={ex.get('cwe')}, Dist={ex.get('distance'):.4f}")
            else:
                print("RAG retrieval failed or returned no results.")
            
            time_rag = time.time() - start_time_rag

        # 3. DL Module
        dl_score = 0.5
        time_dl = 0
 



        if USE_DL_MODULE:
            start_time_dl = time.time()
            print("Running DL Prediction (currently dummied if model not fully init)...")
            dl_score = get_dl_prediction_with_metadata(target_code, full_row)
            print(f"DL Prediction Score: {dl_score:.4f}")
            time_dl = time.time() - start_time_dl

        # 4. CoT Guidance
        cot_guidance = ""

        if USE_COT:
            print("Generating CoT Guidance...")
            cot_guidance = get_project_cot_guidance(sat_results)
            # print(f"CoT Guidance: {cot_guidance}")

        # 5. Build Prompt
        print("Building Prompt...")
        prompt = build_prompt(target_code, sat_results_summary, retrieved_examples, dl_score, cot_guidance)
        # print("--- PROMPT ---")
        # print(prompt)
        # print("--- END PROMPT ---")

        # Optional: Lưu prompt để debug
        # with open(f"prompt_debug_{processing_idx}.txt", "w", encoding='utf-8') as f_prompt:
        #     f_prompt.write(prompt)

        # 6. Call LLM
        start_time_call = time.time()
        print("Calling API...")
        llm_output = call_llm(prompt)
        time_call = time.time() - start_time_call

        print("\n--- FINAL RESULT ---")

        if llm_output:
            print(f"LLM Raw Output: {json.dumps(llm_output, indent=2, ensure_ascii=False)}")
        else:
            print("Failed to get result from LLM.")

        # 7. Parse LLM Output
        pred_label_llm = 0 # Mặc định là không có lỗ hổng
        pred_score_llm = 0.0 # Mặc định confidence thấp
        explanation_llm = "N/A"
        cwe_ids_llm = []

        if llm_output and llm_output.get("error") is None:
            # Obtain label
            if llm_output.get("vulnerable") is True: # Gemini có thể trả về string "true" thay vì boolean
                pred_label_llm = 1
            elif llm_output.get("vulnerable") is False:
                pred_label_llm = 0
            else: # Xử lý trường hợp 'vulnerable' không phải boolean (hoặc None)
                print(f"Warning: LLM 'vulnerable' field has unexpected value: {llm_output.get('vulnerable')}")
                pred_label_llm = 0 # Hoặc một giá trị thể hiện lỗi/không xác định
            
            # Obtain confidence score
            confidence = llm_output.get("confidence_score")
            if isinstance(confidence, (int, float)):
                pred_score_llm = float(confidence)
            elif confidence is not None:
                 print(f"Warning: LLM 'confidence_score' is not a number: {confidence}")

            # Obtain CWE IDs
            explanation_llm = llm_output.get("explanation", "No explanation provided.")
            cwe_ids_llm = llm_output.get("cwe_id", [])
        else:
            error_msg = llm_output.get('error', 'Unknown error') if llm_output is not None else 'Unknown error (llm_output is None)'
            print(f"Error from LLM for sample {processing_idx}: {error_msg}")
            # Xử lý khi Gemini lỗi: có thể gán một nhãn mặc định hoặc bỏ qua sample này trong tính metrics
            pred_label_llm = -1 # Đánh dấu là lỗi, để loại bỏ khỏi tính toán metrics nếu muốn
            pred_score_llm = 0.0 # Hoặc -1

        # Chỉ thêm vào list tính metrics nếu Gemini không báo lỗi nghiêm trọng (ví dụ pred_label_llm != -1)
        if pred_label_llm != -1:
            all_pred_labels.append(pred_label_llm)
            all_pred_scores.append(pred_score_llm) # Sử dụng score này cho AUC
        else: 
            # Nếu lỗi, ta cũng cần điền true_label tương ứng vào một list riêng để trừ đi khi tính metrics
            # Hoặc đơn giản là không thêm true_label của sample lỗi vào all_true_labels ban đầu
            # (Cách hiện tại: true_label đã thêm, pred_label thì không => độ dài sẽ lệch)
            # => Sửa: Chỉ thêm true_label nếu dự đoán thành công
            # Hoặc cách khác: Tạo 1 cặp (true, pred) hoàn chỉnh
            pass # Hiện tại đang bỏ qua sample lỗi trong list pred.
                 # Sửa: Ta cần có cùng số lượng true và pred label để tính metric
                 # Do đó, nếu true_label đã add ở trên, thì phải đảm bảo pred_label cũng add.
                 # Nếu Gemini lỗi, tạm coi là dự đoán sai hoàn toàn (vd: nếu true=1, pred=0 và ngược lại)
                 # Hoặc an toàn hơn: remove true_label tương ứng
                 # Hiện tại, ta sẽ có list `all_pred_labels` ngắn hơn `all_true_labels` nếu có lỗi
                 # => Cần lọc `all_true_labels` tương ứng với các dự đoán thành công.

        results_output.append({
            "csv_row_index": processing_idx,
            "true_label": true_label,
            "predicted_label_llm": pred_label_llm,
            "confidence_llm": pred_score_llm,
            "cwe_llm": cwe_ids_llm,
            "explanation_llm": explanation_llm,
            "time_sat_s": round(time_sat, 2),
            "time_rag_s": round(time_rag, 2) if USE_RAG else 0,
            "time_dl_s": round(time_dl, 2) if USE_DL_MODULE else 0,
            "time_LLM_s": round(time_call, 2),
            "sat_cppcheck_errors_severity_count": num_cppcheck_errors_type, # Số lỗi có severity 'error'
            "sat_cppcheck_total_issues_count": total_cppcheck_warnings_count # Tổng số issues Cppcheck tìm thấy
        })

        # Ngủ một chút để tránh rate limit của API (nếu có)
        time.sleep(3) # 1 giây, có thể tăng/giảm

    # --- Lọc các sample lỗi ra khỏi danh sách true_labels để tính metrics ---
    # Tạo danh sách true labels tương ứng với các dự đoán thành công
    successful_true_labels = [res['true_label'] for res in results_output if res['predicted_label_llm'] != -1]
    successful_pred_labels = [res['predicted_label_llm'] for res in results_output if res['predicted_label_llm'] != -1]
    successful_pred_scores = [res['confidence_llm'] for res in results_output if res['predicted_label_llm'] != -1]

    # --- Tính toán và In Metrics ---
    print("\n\n--- OVERALL PERFORMANCE METRICS ---")
    if not successful_pred_labels or not successful_true_labels:
        print("No successful predictions to calculate metrics.")
    else:
        try:
            accuracy = accuracy_score(successful_true_labels, successful_pred_labels)
            precision = precision_score(successful_true_labels, successful_pred_labels, zero_division=0)
            recall = recall_score(successful_true_labels, successful_pred_labels, zero_division=0)
            f1 = f1_score(successful_true_labels, successful_pred_labels, zero_division=0)
            
            print(f"Total samples processed (successfully predicted by LLM): {len(successful_pred_labels)}")
            print(f"Accuracy: {accuracy:.4f}")
            print(f"Precision: {precision:.4f}")
            print(f"Recall: {recall:.4f}")
            print(f"F1-Score: {f1:.4f}")

            # ROC AUC cần xác suất của class dương (vulnerable)
            # Nếu confidence_score là độ tin cậy của Gemini vào quyết định (vulnerable=true/false)
            # và không phải là xác suất của class vulnerable, thì AUC có thể không chính xác.
            # Giả sử confidence_score phản ánh P(vulnerable=TRUE) khi predicted_label_gemini=1
            # và 1-P(vulnerable=TRUE) khi predicted_label_gemini=0
            # Hoặc đơn giản hơn, nếu Gemini trả về một score nào đó cho "mức độ vulnerable"
            # (0 đến 1), thì dùng trực tiếp score đó.
            # Hiện tại, `pred_score_llm` là `confidence_score`.
            if len(set(successful_true_labels)) > 1 : # Cần cả 2 class để tính AUC
                try:
                    roc_auc = roc_auc_score(successful_true_labels, successful_pred_scores) # Dùng confidence score
                    print(f"ROC AUC Score (based on confidence): {roc_auc:.4f}")
                except ValueError as e_auc:
                     print(f"Could not calculate ROC AUC: {e_auc} (Perhaps only one class present in true labels after filtering).")
                     # print(f"Debug successful_true_labels: {set(successful_true_labels)}")
                     # print(f"Debug successful_pred_scores: {successful_pred_scores[:10]}")

            else:
                print("ROC AUC Score: Not applicable (only one class present in true labels).")

            print("\nConfusion Matrix:")
            cm = confusion_matrix(successful_true_labels, successful_pred_labels)
            print(cm)
            # Hàng là true, cột là predicted
            # TN, FP
            # FN, TP
            tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (cm[0,0] if len(successful_pred_labels) > 0 else 0, 0,0,0) # Xử lý trường hợp chỉ có 1 class
            if len(successful_pred_labels) > 0 and cm.size !=4 : # xử lý khi chỉ có 1 class dự đoán/thực tế
                if len(set(successful_true_labels)) == 1 and len(set(successful_pred_labels)) == 1:
                    if successful_true_labels[0] == 0 and successful_pred_labels[0] == 0: tn = len(successful_true_labels)
                    elif successful_true_labels[0] == 1 and successful_pred_labels[0] == 1: tp = len(successful_true_labels)
                    elif successful_true_labels[0] == 0 and successful_pred_labels[0] == 1: fp = len(successful_true_labels)
                    elif successful_true_labels[0] == 1 and successful_pred_labels[0] == 0: fn = len(successful_true_labels)

            print(f"  True Positives (TP): {tp}")  # Vulnerable & Predicted Vulnerable
            print(f"  True Negatives (TN): {tn}")  # Clean & Predicted Clean
            print(f"  False Positives (FP) / Type I Error: {fp}") # Clean but Predicted Vulnerable
            print(f"  False Negatives (FN) / Type II Error: {fn}") # Vulnerable but Predicted Clean

        except Exception as e_metrics:
            print(f"Error calculating metrics: {e_metrics}")
            # print(f"Debug: successful_true_labels ({len(successful_true_labels)}): {successful_true_labels[:5]}")
            # print(f"Debug: successful_pred_labels ({len(successful_pred_labels)}): {successful_pred_labels[:5]}")


    # --- Lưu kết quả chi tiết ra file ---
    output_filename = f"result/llm_results_rows_{CSV_START_ROW}_{CSV_END_ROW-1}.csv"
    try:
        df_results = pd.DataFrame(results_output)
        df_results.to_csv(output_filename, index=False, encoding='utf-8-sig')
        print(f"\nDetailed results saved to: {output_filename}")
    except Exception as e_save:
        print(f"Error saving results to CSV: {e_save}")

    total_time_taken = time.time() - start_time_total
    print(f"\nTotal execution time: {total_time_taken:.2f} seconds.")
    if len(df_input) > 0 :
        print(f"Average time per sample: {(total_time_taken / len(df_input)):.2f} seconds.")

if __name__ == "__main__":
    # Kích hoạt môi trường ảo nếu chưa có (cho tiện khi chạy trực tiếp)
    # if os.environ.get("VIRTUAL_ENV") is None:
    #    print("Activating virtual environment...")
    #    # Lệnh này có thể không hoạt động tùy shell, tốt nhất là activate thủ công
    #    subprocess.call("source venv/bin/activate", shell=True, executable='/bin/bash')
    print("Training GNN model...")
    if torch.cuda.is_available():
     device = torch.device('cuda')
     gpu_name = torch.cuda.get_device_name(0)
     gpu_memory = torch.cuda.get_device_properties(0).total_memory / 1024**3
     print(f"✅ GPU DETECTED: {gpu_name}")
     print(f"💾 VRAM: {gpu_memory:.1f} GB")
     print(f"🔥 Using device: {device}")
     
     # Optimize for RTX 3060
     torch.backends.cudnn.benchmark = True  # Speed boost for fixed input sizes
     torch.cuda.empty_cache()  # Clear any leftover memory
     
     # Set memory management (important for 6GB VRAM)
     torch.cuda.set_per_process_memory_fraction(0.9)  # Use 90% of VRAM max
    train_gnn_model(INPUT_CSV_FILE)
    main()