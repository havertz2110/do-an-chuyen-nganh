# cot_library_project.py

# Lấy lại các category và knowledge base từ DLAP
from cot_library_dlap import KNOWLEDGE_BASE as DLAP_KNOWLEDGE_BASE
from cot_library_dlap import CLASSIFICATION as DLAP_CLASSIFICATION

# --- Định nghĩa các category mới hoặc đã được tinh chỉnh ---
PROJECT_CLASSIFICATION = DLAP_CLASSIFICATION + [
    'portability issue',
    'incorrect logic', # Gộp các lỗi logic, điều kiện
    'uninitialized data', # Gộp uninit variable/member
    'resource leak',
    'use after free',
    'integer overflow/underflow', # Có thể dùng "wrap-around error" của DLAP
    'format string vulnerability', # Cụ thể hơn "injection"
    'memory corruption', # Chung cho các lỗi như double free, invalid free
    'style/best practice' # Cho các lỗi thuần túy style không gây ra lỗ hổng trực tiếp
]
PROJECT_CLASSIFICATION = sorted(list(set(PROJECT_CLASSIFICATION))) # Loại bỏ trùng lặp và sắp xếp

# --- Knowledge Base của Dự án ---
# Bắt đầu bằng cách sao chép từ DLAP, sau đó thêm/sửa
PROJECT_KNOWLEDGE_BASE = DLAP_KNOWLEDGE_BASE.copy()

# --- Thêm/Cập nhật CoT cho các lỗi Cppcheck ---

# Portability Issues (CWE-758)
PROJECT_KNOWLEDGE_BASE['portability issue'] = """
    analysis_step 0: Understand the code's purpose and target platforms.
    analysis_step 1: Identify the operation flagged as non-portable (e.g., pointer-integer cast, specific function call like fflush on input, sizeof(void), shifting negative values).
    analysis_step 2: Determine why this operation is non-portable:
        - Does it rely on specific data type sizes (e.g., int vs. pointer)?
        - Does it invoke implementation-defined or undefined behavior according to C/C++ standards?
        - Does it use platform-specific extensions (e.g., GNU C extensions)?
    analysis_step 3: Assess the potential impact on different architectures (32-bit vs. 64-bit, different OS).
        - Could data be truncated?
        - Could it lead to incorrect calculations or crashes?
    analysis_step 4: Review if the code has conditional compilation (#ifdef) to handle platform differences for this operation.
    analysis_step 5: Consider safer alternatives:
        - Use portable types like `uintptr_t` or `intptr_t` for pointer-integer conversions if absolutely necessary.
        - Avoid casting between incompatible pointer types (e.g. float* to double*).
        - Use standard library functions that are well-defined across platforms.
        - For bit shifts, ensure the value being shifted is positive and the shift amount is within valid range for the type.
    analysis_step 6: Conclude if this non-portable behavior introduces a security risk (e.g., if truncation leads to buffer overflows or incorrect security checks) or is primarily a maintainability/correctness issue.
"""

# Incorrect Logic / Control Flow (CWE-570, CWE-571, CWE-398 for logic)
PROJECT_KNOWLEDGE_BASE['incorrect logic'] = """
    analysis_step 0: Understand the intended logic and control flow of the function.
    analysis_step 1: Identify the specific condition or expression flagged by Cppcheck (e.g., always true/false, redundant, suspicious operator usage, opposite/identical inner condition, assignment in condition).
    analysis_step 2: Analyze why the condition is considered incorrect or redundant:
        - Is it due to a typo in an operator (e.g., `|` instead of `&`, `=` instead of `==`)?
        - Is it a logical flaw where a variable's state makes the condition predetermined?
        - Is there dead code due to unreachable branches?
        - Is an assignment (`=`) being used where a comparison (`==`) was intended within a condition?
    analysis_step 3: Evaluate the impact of this incorrect logic:
        - Does it lead to unintended behavior or skip critical operations?
        - Does it create an exploitable state or bypass a security check?
        - Does it make the code harder to understand and maintain?
    analysis_step 4: For conditions involving pointer arithmetic (e.g., `ptr+1 == NULL`), verify if it correctly checks for valid states or relies on undefined behavior (pointer overflow).
    analysis_step 5: For bitmask checks (e.g., `(X & MASK) == VAL`), ensure MASK and VAL are consistent and the check achieves the intended purpose.
    analysis_step 6: Conclude if the incorrect logic leads to a vulnerability or is a bug affecting correctness/readability.
"""

# Uninitialized Data (CWE-457, CWE-665 for unassigned)
PROJECT_KNOWLEDGE_BASE['uninitialized data'] = """
    analysis_step 0: Understand the function's purpose and data flow.
    analysis_step 1: Identify the variable, struct member, or allocated memory flagged as uninitialized or unassigned.
    analysis_step 2: Trace back from the point of use to its declaration or allocation.
        - Was there any assignment or initialization operation before this use?
        - If it's a class member, was it initialized in all constructors?
        - If memory was allocated (e.g., malloc), was it subsequently initialized (e.g., memset, or by filling it)?
    analysis_step 3: Determine how the uninitialized data is being used:
        - Is it used in a calculation?
        - Is it used as a condition in a control flow statement?
        - Is it passed to another function?
        - Is it dereferenced (if a pointer)?
    analysis_step 4: Assess the potential impact of using uninitialized data:
        - Could it lead to crashes (e.g., uninitialized pointer dereference)?
        - Could it result in undefined or unpredictable behavior?
        - Could it leak sensitive information (if memory contains remnants of previous data)?
        - Could it be exploited to control program flow or bypass security checks?
    analysis_step 5: Recommend proper initialization at declaration, in constructors, or immediately after allocation.
    analysis_step 6: Conclude if the use of uninitialized data poses a security risk.
"""

# Resource Leak (CWE-401, CWE-404, CWE-771, CWE-772, CWE-775)
# (DLAP's "improper resource control" is good, but we can make one more specific for leaks)
PROJECT_KNOWLEDGE_BASE['resource leak'] = """
    analysis_step 0: Understand the function's lifecycle and resource management responsibilities.
    analysis_step 1: Identify the resource that is potentially being leaked (e.g., memory allocated by `malloc`/`new`, file handles from `fopen`, sockets, locks).
    analysis_step 2: Pinpoint where the resource is allocated or acquired.
    analysis_step 3: Analyze all possible execution paths from allocation to the end of the function or relevant scope.
        - Is there a corresponding deallocation/release call (e.g., `free`/`delete`, `fclose`, `close`) on EVERY path?
        - Consider normal execution paths.
        - Consider paths due to error conditions and early returns.
        - Consider paths involving exceptions (if applicable in C++, ensure RAII or `finally` blocks).
    analysis_step 4: If the resource is a class member (C++):
        - Is it deallocated in the destructor?
        - If the class manages ownership, are copy/move constructors and assignment operators implemented correctly to prevent leaks or double frees (Rule of Three/Five/Zero)?
        - Does the class lack a virtual destructor if it's a base class for polymorphic deletion (CWE-404)?
    analysis_step 5: If the return value of an allocation function is ignored or lost (CWE-771), this is a direct leak.
    analysis_step 6: For `realloc` usage, check if the original pointer is cleared AND freed upon failure (CWE-401 common mistake).
    analysis_step 7: Determine the impact of the leak:
        - Is it a one-time small leak or can it accumulate over time (e.g., in a loop or frequently called function)?
        - Can it lead to denial of service by exhausting system resources?
    analysis_step 8: Conclude if a resource leak vulnerability exists and suggest ensuring resources are always released.
"""

# Use After Free (CWE-416, CWE-672 - deallocret, accessMoved, accessForwarded)
PROJECT_KNOWLEDGE_BASE['use after free'] = """
    analysis_step 0: Understand the function's data flow and memory management.
    analysis_step 1: Identify the pointer or object (`varname` or `this`) that is flagged.
    analysis_step 2: Locate the point where this memory/object is deallocated or released (e.g., `free(varname)`, `delete varname`, object goes out of scope if `this` is involved after a `delete this` or similar).
    analysis_step 3: Locate the point where the same memory/object is subsequently used (dereferenced, member accessed, passed to a function).
    analysis_step 4: Confirm that there is a valid execution path from deallocation to the subsequent use without re-allocation or re-initialization of the pointer/object.
    analysis_step 5: Analyze the type of use:
        - Is it a read operation (potential information disclosure or crash)?
        - Is it a write operation (potential memory corruption, control flow hijack)?
    analysis_step 6: For `deallocret` (CWE-672), specifically check if a pointer to deallocated memory is being returned or dereferenced upon return.
    analysis_step 7: For `accessMoved` or `accessForwarded` (CWE-672 with C++ move semantics), verify if a variable is accessed after its resources have been moved to another object.
    analysis_step 8: Determine the potential impact: Can an attacker control the data written to the freed memory before it's used again? Can it lead to arbitrary code execution?
    analysis_step 9: Conclude if a use-after-free vulnerability exists and recommend nullifying pointers after free or ensuring objects are not used post-move/destruction.
"""

# Integer Overflow/Underflow (CWE-190, CWE-191, related to DLAP's "wrap-around error")
# We can reuse/enhance DLAP's "wrap-around error"
PROJECT_KNOWLEDGE_BASE['integer overflow/underflow'] = """
    analysis_step 0: Understand the code's numerical calculations and their context.
    analysis_step 1: Identify the specific arithmetic operation (addition, subtraction, multiplication) and the variables involved that are flagged for potential overflow/underflow.
    analysis_step 2: Determine the data types of the operands and the result (e.g., signed/unsigned int, short, long).
    analysis_step 3: Analyze the range of possible values for the operands.
        - Are they derived from user input?
        - Are they loop counters or accumulators?
    analysis_step 4: For the specific operation, determine if the result could exceed the maximum value (overflow) or fall below the minimum value (underflow) for the result's data type.
        - E.g., `INT_MAX + 1` for signed int overflow.
        - E.g., `0U - 1U` for unsigned int underflow (wraps to `UINT_MAX`).
    analysis_step 5: Check for any explicit checks or mitigations against overflow/underflow before the operation occurs (e.g., checking if `a > INT_MAX - b` before `a + b`).
        - Is the check itself valid (e.g., `x + c < x` is undefined for signed overflow - CWE-391)?
    analysis_step 6: If an overflow/underflow occurs, how is the resulting (wrapped) value used?
        - Is it used for memory allocation size (can lead to small allocation, then buffer overflow)?
        - Is it used in security-critical checks (can bypass checks)?
        - Is it used for array indexing?
    analysis_step 7: Differentiate between signed overflow (undefined behavior) and unsigned wraparound (well-defined behavior, but often unintended).
    analysis_step 8: Conclude if an integer overflow/underflow vulnerability exists and its potential impact. Recommend using larger data types, pre-condition checks, or saturation arithmetic.
"""
# Ensure "wrap-around error" in DLAP's KNOWLEDGE_BASE is updated or aliased if needed.
if 'wrap-around error' in PROJECT_KNOWLEDGE_BASE and 'integer overflow/underflow' not in PROJECT_KNOWLEDGE_BASE:
    PROJECT_KNOWLEDGE_BASE['integer overflow/underflow'] = PROJECT_KNOWLEDGE_BASE['wrap-around error']
elif 'wrap-around error' not in PROJECT_KNOWLEDGE_BASE and 'integer overflow/underflow' in PROJECT_KNOWLEDGE_BASE :
    PROJECT_KNOWLEDGE_BASE['wrap-around error'] = PROJECT_KNOWLEDGE_BASE['integer overflow/underflow']


# Format String Vulnerability (CWE-134, related to several Cppcheck printf/scanf errors)
PROJECT_KNOWLEDGE_BASE['format string vulnerability'] = """
    analysis_step 0: Understand the function's purpose, especially how it handles formatted input/output.
    analysis_step 1: Identify calls to format functions (e.g., `printf`, `sprintf`, `scanf` families).
    analysis_step 2: Examine the format string argument for these functions.
        - Is the format string a constant literal (generally safe)?
        - Is the format string derived from or controllable by user input or external data (highly dangerous)?
    analysis_step 3: If the format string is (or can be) user-controlled:
        - This is a direct format string vulnerability.
        - An attacker can use format specifiers like `%s`, `%x`, `%n` to read from/write to arbitrary memory locations.
    analysis_step 4: If the format string is constant, check the arguments passed to the function:
        - `wrongPrintfScanfArgNum` (CWE-685): Does the number of arguments match the number of format specifiers? Mismatch can lead to reading from unintended stack locations or crashes.
        - `invalid(Scanf|Printf)ArgType_*` (CWE-686): Do the types of arguments match the types expected by the format specifiers (e.g., `%s` expects `char*`, `%d` expects `int`)? Mismatch can lead to type confusion, crashes, or information disclosure.
        - `invalidScanfFormatWidth` (CWE-687 for scanf with %s without width leading to CWE-120): For `scanf` with `%s`, is a field width specified to prevent buffer overflows (e.g., `%10s` for a buffer of size 11)?
        - `invalidPrintfArgType_n` (CWE-686, CWE-134): Is `%n` being used? This specifier writes the number of bytes written so far to an integer pointer argument. If an attacker controls the format string or other parts of it, they can use `%n` to write to arbitrary memory locations.
    analysis_step 5: For `sprintfOverlappingData` (CWE-628), check if source and destination buffers overlap, which is undefined behavior.
    analysis_step 6: Conclude if a format string vulnerability exists, its type (e.g., user-controlled format string, argument mismatch, `%n` abuse), and potential impact (information disclosure, denial of service, arbitrary code execution). Recommend always using constant format strings or, if dynamic content is needed, carefully constructing the output without format specifiers from user input.
"""
# Map relevant DLAP "injection" if it exists
if 'injection' in PROJECT_KNOWLEDGE_BASE and 'format string vulnerability' not in PROJECT_KNOWLEDGE_BASE:
     PROJECT_KNOWLEDGE_BASE['format string vulnerability'] = PROJECT_KNOWLEDGE_BASE['injection'] # Or a modified version
elif 'format string injection' in PROJECT_KNOWLEDGE_BASE: # If DLAP already has a specific one
     PROJECT_KNOWLEDGE_BASE['format string vulnerability'] = PROJECT_KNOWLEDGE_BASE['format string injection']


# Memory Corruption (CWE-415 doubleFree, CWE-762 mismatchAllocDealloc, invalidFree)
PROJECT_KNOWLEDGE_BASE['memory corruption'] = """
    analysis_step 0: Understand the function's memory allocation and deallocation patterns.
    analysis_step 1: Identify the specific memory operation flagged (e.g., `doubleFree`, `mismatchAllocDealloc`, `invalidFree`).
    analysis_step 2: For `doubleFree` (CWE-415):
        - Trace the pointer `varname`.
        - Confirm it's being passed to a deallocation function (e.g., `free`, `delete`) more than once without an intervening allocation.
        - Check all execution paths.
    analysis_step 3: For `mismatchAllocDealloc` (CWE-762):
        - Identify how `varname` was allocated (e.g., `malloc`, `new`, `new[]`).
        - Identify how it's being deallocated (e.g., `free`, `delete`, `delete[]`).
        - Confirm if there's a mismatch (e.g., `malloc` with `delete`, `new` with `free`, `new[]` with `delete`).
    analysis_step 4: For `invalidFree` (Cppcheck specific, not a direct CWE but leads to corruption):
        - Check if an address with an offset from `malloc` is being freed. Memory must be freed using the exact pointer returned by allocation.
    analysis_step 5: Assess the impact:
        - Double free can corrupt heap metadata, leading to crashes or potential exploitation (e.g., by overwriting chunk metadata to achieve arbitrary write).
        - Mismatched alloc/dealloc is undefined behavior, often leading to crashes or heap corruption.
    analysis_step 6: Conclude if a memory corruption vulnerability exists. Recommend ensuring memory is freed exactly once and with the correct deallocation function corresponding to its allocation.
"""
# Link to DLAP's "pointer allocate/free issue" if it's more general
if 'pointer allocate/free issue' in PROJECT_KNOWLEDGE_BASE:
    if 'memory corruption' not in PROJECT_KNOWLEDGE_BASE:
        PROJECT_KNOWLEDGE_BASE['memory corruption'] = PROJECT_KNOWLEDGE_BASE['pointer allocate/free issue']


# Style / Best Practice (Cho các lỗi severity 'style' hoặc CWE-398 không rõ ràng)
PROJECT_KNOWLEDGE_BASE['style/best practice'] = """
    analysis_step 0: Understand the code segment and the specific style or best practice Cppcheck is highlighting.
    analysis_step 1: Identify the Cppcheck error ID and message (e.g., `unusedVariable`, `variableScope`, `cstyleCast`, `redundantAssignment`, `noExplicitConstructor`).
    analysis_step 2: Determine why this is considered a style issue or a deviation from best practices:
        - Does it make the code harder to read or maintain?
        - Could it lead to subtle bugs if not understood correctly (even if not directly a vulnerability)?
        - Is it an inefficient way of doing something?
        - Does it violate common coding conventions (e.g., Rule of Three/Five for C++)?
    analysis_step 3: While not always a direct security vulnerability, consider if this style issue could indirectly contribute to one by:
        - Obscuring real bugs.
        - Making secure coding harder.
        - Leading to developer misunderstanding.
    analysis_step 4: Suggest the recommended practice or a cleaner way to write the code.
    analysis_step 5: Conclude that this is primarily a code quality/maintainability issue, but good practices are important for overall security. Note if it could escalate under certain conditions.
"""
# Link to DLAP's "coding standards"
if 'coding standards' in PROJECT_KNOWLEDGE_BASE:
    PROJECT_KNOWLEDGE_BASE['style/best practice'] = PROJECT_KNOWLEDGE_BASE['coding standards']


# --- Mapping từ Cppcheck Error ID và CWE sang PROJECT_KNOWLEDGE_BASE keys ---
# Đây là phần quan trọng cần xây dựng cẩn thận
CPPCHECK_TO_PROJECT_COT_MAP = {
    # CWE based (ưu tiên cao nhất)
    "CWE-119": "buffer overflow", # invalidscanf
    "CWE-120": "buffer overflow", # (Thường là kết quả của nhiều lỗi khác)
    "CWE-128": "out-of-bounds access", # signedCharArrayIndex
    "CWE-131": "buffer overflow", # negativeMemoryAllocationSize, incompleteArrayFill
    "CWE-134": "format string vulnerability", # Chung cho format string
    "CWE-190": "integer overflow/underflow", # integerOverflow, floatConversionOverflow
    "CWE-191": "integer overflow/underflow", # (Integer Underflow)
    "CWE-195": "integer overflow/underflow", # signConversion (có thể là wrap-around)
    "CWE-197": "integer overflow/underflow", # truncLongCastAssignment, checkCastIntToCharAndBack
    "CWE-252": "improper exception handling", # ignoredReturnValue (có thể là coding standard nữa)
    "CWE-362": "race condition", # raceAfterInterlockedDecrement
    "CWE-369": "division by zero", # zerodiv, zerodivcond, nanInArithmeticExpression
    "CWE-391": "integer overflow/underflow", # invalidTestForOverflow
    "CWE-398": "style/best practice", # Rất nhiều lỗi style/logic được Cppcheck map vào đây.
                                      # Sẽ override bằng error ID nếu có CoT cụ thể hơn.
    "CWE-401": "resource leak", # memleak, memleakOnRealloc, leakUnsafeArgAlloc
    "CWE-404": "resource leak", # virtualDestructor (dẫn đến leak)
    "CWE-415": "memory corruption", # doubleFree
    "CWE-416": "use after free", # deallocuse
    "CWE-457": "uninitialized data", # uninitdata, uninitStructMember
    "CWE-467": "pointer issues", # sizeofwithsilentarraypointer, pointerSize, arithOperationsOnVoidPointer
    "CWE-475": "pointer issues", # varFuncNullUB (liên quan đến NULL pointer và variadic)
    "CWE-476": "null pointer dereference", # nullPointer, nullPointerDefaultArg, nullPointerRedundantCheck
    "CWE-480": "improper exception handling", # rethrowNoCurrentException
    "CWE-561": "style/best practice", # unusedFunction, duplicateBreak, unreachableCode
    "CWE-562": "pointer issues", # autoVariables, returnReference, etc. (dangling pointers/references)
    "CWE-563": "style/best practice", # unusedScopedObject, redundantCopy, redundantAssignment, unusedVariable...
    "CWE-570": "incorrect logic", # knownConditionTrueFalse, unsignedLessThanZero, comparePointers, etc.
    "CWE-571": "incorrect logic", # pointerArithBool, badBitmaskCheck, incorrectLogicOperator, assignmentInCondition, etc.
    "CWE-587": "pointer issues", # assignBoolToPointer
    "CWE-590": "pointer allocate/free issue", # autovarInvalidDeallocation
    "CWE-595": "pointer issues", # literalWithCharPtrCompare, charLiteralWithCharPtrCompare
    "CWE-597": "style/best practice", # stlIfStrFind
    "CWE-628": "improper input validation", # invalidFunctionArg, sprintfOverlappingData, uselessCallsCompare, funcArgNamesDifferent
    "CWE-664": "improper resource control", # boostForeachError, IOWithoutPositioning, readWriteOnlyFile, etc. (iterator, file issues)
    "CWE-665": "pointer issues", # memsetClassReference, mallocOnClassError, selfInitialization, unassignedVariable, strPlusChar
    "CWE-667": "race condition", # localMutex
    "CWE-672": "use after free", # deallocret, accessMoved, accessForwarded
    "CWE-682": "pointer calculation error", # nullPointerArithmetic, sizeofDivisionMemfunc, etc. (sizeof issues)
    "CWE-683": "style/best practice", # funcArgOrderDifferent
    "CWE-685": "format string vulnerability", # wrongPrintfScanfArgNum, wrongPrintfScanfParameterPositionError
    "CWE-686": "format string vulnerability", # invalid(Scanf|Printf)ArgType_*
    "CWE-687": "buffer overflow", # memsetZeroBytes (có thể), invalidScanfFormatWidth
    "CWE-688": "portability issue", # memsetFloat, va_start_wrongParameter
    "CWE-703": "improper exception handling", # unhandledExceptionSpecification
    "CWE-704": "portability issue", # assignBoolToFloat, invalidLengthModifierError, invalidPointerCast, stlcstrReturn, stlcstrParam
    "CWE-758": "portability issue", # AssignmentAddressToInteger, pointerOutOfBounds, negativeArraySize, etc.
    "CWE-762": "memory corruption", # memsetClass, mallocOnClassWarning, mismatchAllocDealloc, uselessCallsRemove
    "CWE-768": "style/best practice", # unknownEvaluationOrder
    "CWE-771": "resource leak", # leakReturnValNotUsed
    "CWE-772": "resource leak", # leakNoVarFunctionCall
    "CWE-775": "resource leak", # resourceLeak
    "CWE-783": "style/best practice", # clarifyCalculation, clarifyStatement
    "CWE-786": "out-of-bounds access", # negativeIndex, negativeContainerIndex
    "CWE-788": "out-of-bounds access", # arrayIndexOutOfBounds, bufferAccessOutOfBounds, stlOutOfBounds
    "CWE-825": "pointer issues", # derefInvalidIterator
    "CWE-833": "race condition", # globalLockGuard
    "CWE-834": "excessive iteration", # StlMissingComparison
    "CWE-910": "improper resource control", # useClosedFile

    # Cppcheck Error ID based (override CWE-398 or if no CWE)
    "AssignmentAddressToInteger": "portability issue",
    "AssignmentIntegerToAddress": "portability issue",
    "CastIntegerToAddressAtReturn": "portability issue",
    "CastAddressToIntegerAtReturn": "portability issue",
    "autoVariables": "pointer issues", # Dangling pointer
    "returnReference": "pointer issues", # Dangling reference
    "autovarInvalidDeallocation": "pointer allocate/free issue",
    "assignBoolToPointer": "pointer issues",
    "pointerArithBool": "incorrect logic",
    "arrayIndexOutOfBounds": "out-of-bounds access",
    "arrayIndexOutOfBoundsCond": "out-of-bounds access", # Warning version
    "pointerOutOfBounds": "pointer range limitation", # From DLAP, good fit
    "pointerOutOfBoundsCond": "pointer range limitation",
    "negativeIndex": "out-of-bounds access",
    "bufferAccessOutOfBounds": "out-of-bounds access",
    "negativeMemoryAllocationSize": "unlimited resource allocation", # Could lead to small alloc -> overflow
    "memsetZeroBytes": "style/best practice", # Logic error
    "memsetFloat": "portability issue",
    "memsetClass": "memory corruption", # Using on non-POD
    "mallocOnClassWarning": "pointer allocate/free issue",
    "mallocOnClassError": "pointer allocate/free issue",
    "virtualDestructor": "resource leak", # Missing virtual dtor
    "invalidscanf": "buffer overflow", # Classic scanf BO
    "wrongPrintfScanfArgNum": "format string vulnerability",
    "invalidScanfArgType_s": "format string vulnerability", # and other invalid arg types
    "invalidPrintfArgType_n": "format string vulnerability", # %n is dangerous
    "invalidScanfFormatWidth": "buffer overflow", # Related to format string
    "deallocret": "use after free",
    "doubleFree": "memory corruption",
    "memleak": "resource leak",
    "resourceLeak": "resource leak",
    "deallocuse": "use after free",
    "mismatchAllocDealloc": "memory corruption",
    "memleakOnRealloc": "resource leak",
    "nullPointer": "null pointer dereference",
    "nullPointerArithmetic": "pointer calculation error", # Can also be null pointer deref
    "zerodiv": "division by zero",
    "shiftNegativeLHS": "incorrect integer bit shift", # Or portability
    "shiftNegative": "incorrect integer bit shift",
    "raceAfterInterlockedDecrement": "race condition",
    "invalidFree": "memory corruption", # Freeing with offset
    "sprintfOverlappingData": "buffer overflow", # Or format string context
    "shiftTooManyBits": "incorrect integer bit shift",
    "shiftTooManyBitsSigned": "incorrect integer bit shift",
    "integerOverflow": "integer overflow/underflow",
    "signConversion": "integer overflow/underflow", # Can lead to wrap-around
    "truncLongCastAssignment": "integer overflow/underflow",
    "floatConversionOverflow": "integer overflow/underflow",
    "uninitdata": "uninitialized data",
    "uninitStructMember": "uninitialized data",
    "unassignedVariable": "uninitialized data",
    "va_end_missing": "improper resource control",
    # Lỗi style có thể gộp chung hoặc bỏ qua nếu không quan trọng
    "passedByValue": "style/best practice",
    "constParameter": "style/best practice",
    "variableScope": "style/best practice",
    "selfAssignment": "style/best practice",
    "unreachableCode": "style/best practice",
    "unusedVariable": "style/best practice",
    "unusedFunction": "style/best practice",
    "toomanyconfigs": "style/best practice", # Info
    # ...Thêm các mapping khác từ error id cụ thể nếu cần độ chi tiết cao hơn...
}

DEFAULT_PROJECT_COT_GUIDANCE = PROJECT_KNOWLEDGE_BASE.get("unknown", DLAP_KNOWLEDGE_BASE.get("unknown"))

def get_project_cot_guidance(cppcheck_errors: list) -> str:
    """
    Lấy CoT guidance phù hợp dựa trên danh sách lỗi từ Cppcheck.
    Ưu tiên lỗi có CWE ID cụ thể, sau đó là Cppcheck error ID.
    """
    if not cppcheck_errors:
        return DEFAULT_PROJECT_COT_GUIDANCE

    # Thu thập tất cả các category CoT có thể từ các lỗi
    potential_cot_categories = set()

    for error in cppcheck_errors:
        cwe_id = error.get("cwe")
        error_id_cppcheck = error.get("id") # id của lỗi Cppcheck

        mapped_category = None
        # Ưu tiên 1: Map từ CWE ID (nếu có và tồn tại trong map)
        if cwe_id:
            full_cwe = f"CWE-{cwe_id}"
            if full_cwe in CPPCHECK_TO_PROJECT_COT_MAP:
                mapped_category = CPPCHECK_TO_PROJECT_COT_MAP[full_cwe]
            # Fallback cho CWE-398, thử map bằng error_id nếu có
            elif full_cwe == "CWE-398" and error_id_cppcheck in CPPCHECK_TO_PROJECT_COT_MAP:
                 mapped_category = CPPCHECK_TO_PROJECT_COT_MAP[error_id_cppcheck]
            elif full_cwe == "CWE-398": # Nếu vẫn là CWE-398 chung chung
                 mapped_category = "style/best practice"


        # Ưu tiên 2: Map từ Cppcheck error ID (nếu chưa map từ CWE hoặc CWE là chung chung)
        if not mapped_category and error_id_cppcheck in CPPCHECK_TO_PROJECT_COT_MAP:
            mapped_category = CPPCHECK_TO_PROJECT_COT_MAP[error_id_cppcheck]

        if mapped_category and mapped_category in PROJECT_KNOWLEDGE_BASE:
            potential_cot_categories.add(mapped_category)
        elif mapped_category: # Mapped category không có trong knowledge base -> dùng default
            logger.warning(f"Mapped category '{mapped_category}' not found in PROJECT_KNOWLEDGE_BASE for error: {error}")


    if not potential_cot_categories:
        # Nếu không map được gì, thử tìm dựa trên severity (ví dụ)
        # Hoặc dựa trên message (phức tạp hơn)
        # Hiện tại, trả về default nếu không có map cụ thể
        # print("No specific CoT categories identified from Cppcheck errors. Using default.")
        return DEFAULT_PROJECT_COT_GUIDANCE

    # Logic chọn CoT từ các category đã xác định:
    # Hiện tại: Lấy CoT đầu tiên tìm thấy (có thể không tối ưu nếu có nhiều lỗi khác nhau)
    # Bạn có thể muốn ưu tiên các CoT nghiêm trọng hơn hoặc nối chúng lại.
    # Ví dụ, ưu tiên các lỗi không phải 'style/best practice'
    prioritized_categories = [cat for cat in potential_cot_categories if cat != 'style/best practice']
    if prioritized_categories:
        selected_category = prioritized_categories[0] # Lấy cái đầu tiên không phải style
        print(f"Selected CoT Guidance based on Cppcheck for category: {selected_category}")
        return PROJECT_KNOWLEDGE_BASE[selected_category]
    elif 'style/best practice' in potential_cot_categories: # Nếu chỉ có style
        print("Selected CoT Guidance based on Cppcheck for category: style/best practice")
        return PROJECT_KNOWLEDGE_BASE['style/best practice']

    return DEFAULT_PROJECT_COT_GUIDANCE