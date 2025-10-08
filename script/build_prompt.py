import json
# from cot_templates import get_cot_guidance # Import từ file bạn tạo
import google.generativeai as genai
from google.generativeai import types 

# from openai import OpenAI

# client = OpenAI(
#     base_url="https://openrouter.ai/api/v1",
#     api_key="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",
# )

# client = genai.Client(api_key="AIzaSyBf9oXVDVi2WlDixMaHXf2o7ULC2RzPUdo")
genai.configure(api_key="AIzaSyBf9oXVDVi2WlDixMaHXf2o7ULC2RzPUdo")

def format_rag_examples(examples):
    icl_string = "--- BEGIN IN-CONTEXT EXAMPLES ---\n"
    for ex in examples:
        label = "VULNERABLE" if ex.get('label') == 'vulnerable' else "CLEAN"
        cwe = f" (CWE: {ex.get('cwe', 'N/A')})" if label == "VULNERABLE" else ""
        icl_string += f"--- EXAMPLE ({label}{cwe}) ---\n"
        icl_string += f"```c\n{ex.get('code', '// Code not available')}\n```\n"
        # (Optional) Thêm phân tích ngắn về lỗi của ví dụ vulnerable nếu có
    icl_string += "--- END IN-CONTEXT EXAMPLES ---\n\n"
    return icl_string

def build_prompt(target_code, sat_results, retrieved_examples, dl_prediction, cot_guidance):
    # 1. Định dạng Vai trò và Nhiệm vụ
    prompt = """You are an experienced developer who knows the security vulnerability very well. You are conducting a function vulnerability detection task for C/C++ language."""

    # 2. Thêm mã nguồn mục tiêu
    prompt += """The following C/C++ source code needs to be checked for potential security vulnerabilities, you can refer to the types of CWE vulnerabilities that have been announced. You will determine whether this code is vulnerable, and if so, provide detailed information about the type of vulnerability (CWE) and possible remediation."""
    prompt += f"""
    --- TARGET CODE TO ANALYZE ---
    {target_code}
    --- END TARGET CODE TO ANALYZE ---
    """

    # 3. sat_results
    if sat_results:
        prompt += """This is the result of the SAT analysis cppcheck tool. You can use this information to help you in your analysis."""
        prompt += f"""
        --- SAT RESULTS ---
        {sat_results}
        --- END SAT RESULTS ---
        """

    # 4. Thêm ví dụ ICL từ RAG
    if retrieved_examples:
        prompt += """
        Here are some examples of C/C++ source code and their security analysis, including whether they are vulnerable or not. You can use these examples to help you in your analysis:
        """
        prompt += format_rag_examples(retrieved_examples)
    
    # 5. Xây dựng và thêm hướng dẫn CoT
    prompt += f"""
    The following is a chain-of-thought (CoT) guidance to help you in your analysis. You can use this information to help you in your analysis:
    """
    prompt += f"""
    --- CHAIN-OF-THOUGHT GUIDANCE ---
    {cot_guidance}
    --- END CHAIN-OF-THOUGHT GUIDANCE ---
    """
    # 6. Yêu cầu định dạng đầu ra JSON
    prompt += """
    Please provide your analysis in the following JSON format:
    """
    prompt += """
    --- FINAL ANALYSIS AND OUTPUT ---
    {
        "vulnerable": true | false,
        "cwe_id": ["CWE-XXX", "CWE-YYY" | null],
        "confidence_score": <float, 0.0 to 1.0>,
    }
    """

        #     "vulnerable_lines": [<int>, <int> | null],
        # "explanation": "<Detailed explanation of the reasoning steps leading to the conclusion, referencing CoT, SAT, DL, and ICL examples>",
        # "suggested_fix": "<Brief description of how to remediate if a vulnerability exists>"


    return prompt

def call_llm(prompt: str):
    # """Gọi Gemini API thông qua Vertex AI."""
    # aiplatform.init(project=project_id, location=location)

    # # Chọn model Gemini (ví dụ: gemini-1.0-pro)
    # model = aiplatform.gapic.PredictionServiceClient(
    #    client_options={"api_endpoint": f"{location}-aiplatform.googleapis.com"}
    # )
    # # Hoặc dùng các lớp GenerativeModel tiện lợi hơn nếu có
    # # from vertexai.generative_models import GenerativeModel
    # # model = GenerativeModel("gemini-1.0-pro")

    # instance = aiplatform.gapic.PredictRequest(
    #     endpoint=f"projects/{project_id}/locations/{location}/publishers/google/models/gemini-1.0-pro", # Hoặc model khác
    #     instances=[{"content": prompt}],
    #     parameters={"temperature": 0.3, "maxOutputTokens": 1024} # Điều chỉnh tham số
    # )

    try:
        #for google genai
        model = genai.GenerativeModel('gemini-2.0-flash-lite') 
        response = model.generate_content(
            # model="gemini-2.0-flash-lite",
            config=types.GenerateContentConfig(
            system_instruction="You are a helpful assistant for C/C++ source code security analysis. Always provide clear, accurate, and concise answers.",
            # max_output_tokens=500,
            temperature=0.1
            ),
            contents=prompt
        )
        
        # for openrouter
        # completion = client.chat.completions.create(
        #     extra_body={},
        #     model="google/gemini-2.0-flash-exp:free",
        #     messages=[
        #         {
        #             "role": "system",
        #             "content": [
        #                 {
        #                     "type": "text",
        #                     "text": "You are a helpful assistant for C/C++ source code security analysis. Always provide clear, accurate, and concise answers."
        #                 }
        #             ]
        #         },

        #         {
        #             "role": "user",
        #             "content": [
        #                 {
        #                     "type": "text",
        #                     "text": prompt
        #                 }
        #             ]
        #         }
        #     ]
        # )

        # Xử lý response để lấy phần text chứa JSON
        try:
            # for google genai
            # Tùy thuộc vào response object, có thể cần điều chỉnh cách truy cập
            if hasattr(response, "candidates") and response.candidates:
                json_output_str = response.candidates[0].content.parts[0].text
            else:
                print("Error: No valid output received from Gemini.")
                return None

            # for openrouter
            # if hasattr(completion, "choices") and completion.choices:
            #     json_output_str = completion.choices[0].message.content
            # else:
            #     print("Error: No valid output received from Gemini.")
            #     return None

            # Find the JSON string in the output
            start = json_output_str.find('{')
            end = json_output_str.rfind('}')
            if start != -1 and end != -1 and start < end:
                json_str = json_output_str[start:end+1]
            else:
                json_str = json_output_str

            return json.loads(json_str)
        except json.JSONDecodeError:
            print("Error: Could not parse JSON response from Gemini.")
            print("Raw response:", json_output_str)
            return None
        except Exception as e:
            print(f"Unexpected error processing LLM output: {e}")
            return None
    except Exception as e:
        print(f"An error occurred calling Gemini: {e}")
        return None