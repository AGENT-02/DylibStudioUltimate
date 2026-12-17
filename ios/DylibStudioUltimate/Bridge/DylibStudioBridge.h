#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, DSAnalysisDepth) {
    DSAnalysisDepthQuick = 0,
    DSAnalysisDepthDeep = 1,
    DSAnalysisDepthMaximum = 2
};

typedef BOOL (^DSProgressBlock)(double progress, NSString *stageEnglish, NSString *stageArabic);

@interface DylibStudioBridge : NSObject

+ (NSString *)engineVersion;
+ (NSString *)engineCapabilitiesJSON;

// Project Workspace (SQLite3)
- (BOOL)openProjectAtPath:(NSString *)dbPath error:(NSError * _Nullable * _Nullable)error;
- (void)closeProject;
- (NSString *)importBinaryAtPath:(NSString *)sourcePath displayName:(NSString *)displayName;
- (NSString *)recordPatchJSON:(NSString *)patchTxJSON;
- (NSString *)listPatchesJSON;
- (NSString *)createSnapshotNamed:(NSString *)name;
- (NSString *)listSnapshotsJSON;
- (NSString *)saveAnalysisCacheKey:(NSString *)key payloadJSON:(NSString *)payload;
- (NSString *)loadAnalysisCacheKey:(NSString *)key;

// Analysis Session (Rizin + Native Ghidra C++ Decompiler via rz-ghidra + SLEIGH)
- (BOOL)openSessionForBinary:(NSString *)binaryPath sleighHome:(nullable NSString *)sleighHome error:(NSError * _Nullable * _Nullable)error;
- (void)closeSession;
- (NSString *)analyzeEverythingWithDepth:(DSAnalysisDepth)depth progress:(nullable DSProgressBlock)progress;
- (NSString *)listFunctionsJSON;
- (NSString *)decompileFunctionAtVA:(uint64_t)va;
- (NSString *)cfgForFunctionAtVA:(uint64_t)va;
- (NSString *)callGraphJSON;
- (NSString *)xrefsForAddress:(uint64_t)va;
- (NSString *)deobfuscateFunctionAtVA:(uint64_t)va;
- (NSString *)recoverSourceProjectToDir:(NSString *)outputDir format:(NSString *)format;

// Stateless Binary Analysis & Editing Engines
+ (NSString *)analyzeMachOAtPath:(NSString *)path;
+ (NSString *)validateBinaryAtPath:(NSString *)path;
+ (NSString *)recoverObjectiveCAtPath:(NSString *)path;
+ (NSString *)recoverSwiftAtPath:(NSString *)path;
+ (NSString *)demangleSwiftSymbol:(NSString *)mangled;
+ (NSString *)extractStringsAtPath:(NSString *)path minLength:(NSUInteger)minLen;
+ (NSString *)patchStringInBinary:(NSString *)inputPath
                         outputPath:(NSString *)outputPath
                         fileOffset:(uint64_t)offset
                       originalUTF8:(NSString *)orig
                    replacementUTF8:(NSString *)repl
              allowSectionExpansion:(BOOL)allowExpansion;
+ (NSString *)patchRPathInBinary:(NSString *)inputPath outputPath:(NSString *)outputPath oldRPath:(NSString *)oldRPath newRPath:(NSString *)newRPath;
+ (NSString *)patchDylibDepInBinary:(NSString *)inputPath outputPath:(NSString *)outputPath oldDylib:(NSString *)oldDylib newDylib:(NSString *)newDylib;
+ (NSString *)disassembleBinary:(NSString *)path offset:(uint64_t)offset length:(NSUInteger)length baseVA:(uint64_t)baseVA isARM64e:(BOOL)isARM64e;
+ (NSString *)assembleARM64:(NSString *)asmText baseVA:(uint64_t)baseVA;
+ (NSString *)readHexFromBinary:(NSString *)path offset:(uint64_t)offset length:(NSUInteger)length;
+ (NSString *)inspectHexTypesAtBinary:(NSString *)path offset:(uint64_t)offset bigEndian:(BOOL)bigEndian;
+ (NSString *)searchHexPattern:(NSString *)pattern inBinary:(NSString *)path maxResults:(NSUInteger)maxResults;
+ (NSString *)analyzeCryptoAtPath:(NSString *)path windowSize:(NSUInteger)windowSize;
+ (NSString *)cryptoTransformWithRequestJSON:(NSString *)requestJSON;
+ (NSString *)decodeEncodingChain:(NSData *)data maxDepth:(NSInteger)maxDepth;
+ (NSString *)compareBinary:(NSString *)pathA withBinary:(NSString *)pathB;
+ (NSString *)migratePatchesFrom:(NSString *)oldPath to:(NSString *)newPath patchesJSON:(NSString *)patchesJSON;
- (NSString *)analyzeCrashReport:(NSString *)reportText binaryPath:(nullable NSString *)binaryPath;
+ (NSString *)inspectArchiveAtPath:(NSString *)path;
+ (NSString *)extractArchiveSafely:(NSString *)path toDir:(NSString *)destDir maxBytes:(uint64_t)maxBytes;
+ (NSString *)repackDirectory:(NSString *)sourceDir toZipPath:(NSString *)zipPath;

// Universal & Semantic Search + Bilingual Autonomous Multimodal AI Agent
- (NSString *)universalSearchQuery:(NSString *)query filterType:(NSString *)filterType;
- (NSString *)semanticSearchQuery:(NSString *)query;
- (NSString *)executeAIRequest:(NSString *)prompt languageHint:(NSString *)languageHint;
- (NSString *)executeMultimodalAgentRequestJSON:(NSString *)requestJSON;

// Z3 SMT Symbolic Execution & Parameter Type Recovery
- (NSString *)z3AnalyzeFunctionAtVA:(uint64_t)va;

// Perceptual Image Hashing, Visual Resource Replacement, Color, Plist & Atomic Batch Editing
+ (NSString *)fingerprintImageAtPath:(NSString *)imagePath;
+ (NSString *)discoverResourcesAtPath:(NSString *)targetPath;
+ (NSString *)replaceImageInTarget:(NSString *)targetPath
              withReplacementImage:(NSString *)replacementImagePath
                        outputPath:(NSString *)outputPath
                         hintQuery:(NSString *)hintQuery
                        autoSelect:(BOOL)autoSelect;
+ (NSString *)editColorInFile:(NSString *)inputPath
                   outputPath:(NSString *)outputPath
                oldColorOrHint:(NSString *)oldColor
                  newColorSpec:(NSString *)newColorSpec;
+ (NSString *)editPlistOrResourceAtPath:(NSString *)filePath
                             outputPath:(NSString *)outputPath
                                    key:(NSString *)key
                               newValue:(NSString *)newValue;
+ (NSString *)batchProcessBinary:(NSString *)inputPath
                      outputPath:(NSString *)outputPath
                  operationsJSON:(NSString *)operationsJSON;

// Lazy-Loaded Offline Quantized llama.cpp Runtime (Metal / NEON, Zero JIT)
+ (NSString *)loadLocalLLMModelAtPath:(NSString *)ggufPath contextSize:(NSInteger)nCtx threads:(NSInteger)nThreads gpuLayers:(NSInteger)nGpuLayers;
+ (NSString *)unloadLocalLLMModel;
+ (NSString *)localLLMStatusJSON;
+ (NSString *)generateWithLocalLLMSystem:(NSString *)systemPrompt userPrompt:(NSString *)userPrompt maxTokens:(NSInteger)maxTokens temperature:(float)temperature;

@end

NS_ASSUME_NONNULL_END
