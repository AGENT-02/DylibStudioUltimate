#import "DylibStudioBridge.h"
#include "dylib_studio_core.h"

static NSString *DSConsumeCString(char *cstr) {
    if (!cstr) {
        return @"{\"ok\":false,\"error\":\"Native engine returned null\"}";
    }
    NSString *str = [NSString stringWithUTF8String:cstr];
    ds_free_string(cstr);
    return str ?: @"{\"ok\":false,\"error\":\"Invalid UTF-8 returned by native engine\"}";
}

struct DSProgressContext {
    __unsafe_unretained DSProgressBlock block;
};

static int DSProgressTrampoline(double progress, const char *stage_en, const char *stage_ar, void *user_data) {
    if (!user_data) return 0;
    DSProgressContext *ctx = static_cast<DSProgressContext *>(user_data);
    if (!ctx->block) return 0;
    NSString *en = stage_en ? [NSString stringWithUTF8String:stage_en] : @"";
    NSString *ar = stage_ar ? [NSString stringWithUTF8String:stage_ar] : @"";
    BOOL shouldContinue = ctx->block(progress, en, ar);
    return shouldContinue ? 0 : 1;
}

@implementation DylibStudioBridge {
    ds_project_t *_project;
    ds_session_t *_session;
}

- (void)dealloc {
    [self closeSession];
    [self closeProject];
}

+ (NSString *)engineVersion {
    return DSConsumeCString(ds_engine_version());
}

+ (NSString *)engineCapabilitiesJSON {
    return DSConsumeCString(ds_engine_capabilities_json());
}

- (BOOL)openProjectAtPath:(NSString *)dbPath error:(NSError **)error {
    [self closeProject];
    char *err = nullptr;
    _project = ds_project_open(dbPath.UTF8String, &err);
    if (!_project) {
        NSString *msg = err ? [NSString stringWithUTF8String:err] : @"Failed to open project database";
        if (err) ds_free_string(err);
        if (error) {
            *error = [NSError errorWithDomain:@"com.dylibstudio.core" code:1001 userInfo:@{NSLocalizedDescriptionKey: msg}];
        }
        return NO;
    }
    return YES;
}

- (void)closeProject {
    if (_project) {
        ds_project_close(_project);
        _project = nullptr;
    }
}

- (NSString *)importBinaryAtPath:(NSString *)sourcePath displayName:(NSString *)displayName {
    return DSConsumeCString(ds_project_import_binary_json(_project, sourcePath.UTF8String, displayName.UTF8String));
}

- (NSString *)recordPatchJSON:(NSString *)patchTxJSON {
    return DSConsumeCString(ds_project_record_patch_json(_project, patchTxJSON.UTF8String));
}

- (NSString *)listPatchesJSON {
    return DSConsumeCString(ds_project_list_patches_json(_project));
}

- (NSString *)createSnapshotNamed:(NSString *)name {
    return DSConsumeCString(ds_project_create_snapshot_json(_project, name.UTF8String));
}

- (NSString *)listSnapshotsJSON {
    return DSConsumeCString(ds_project_list_snapshots_json(_project));
}

- (NSString *)saveAnalysisCacheKey:(NSString *)key payloadJSON:(NSString *)payload {
    return DSConsumeCString(ds_project_save_analysis_cache_json(_project, key.UTF8String, payload.UTF8String));
}

- (NSString *)loadAnalysisCacheKey:(NSString *)key {
    return DSConsumeCString(ds_project_load_analysis_cache_json(_project, key.UTF8String));
}

- (BOOL)openSessionForBinary:(NSString *)binaryPath sleighHome:(NSString *)sleighHome error:(NSError **)error {
    [self closeSession];
    char *err = nullptr;
    _session = ds_session_open(binaryPath.UTF8String, sleighHome ? sleighHome.UTF8String : nullptr, &err);
    if (!_session) {
        NSString *msg = err ? [NSString stringWithUTF8String:err] : @"Failed to open analysis session";
        if (err) ds_free_string(err);
        if (error) {
            *error = [NSError errorWithDomain:@"com.dylibstudio.core" code:1002 userInfo:@{NSLocalizedDescriptionKey: msg}];
        }
        return NO;
    }
    return YES;
}

- (void)closeSession {
    if (_session) {
        ds_session_close(_session);
        _session = nullptr;
    }
}

- (NSString *)analyzeEverythingWithDepth:(DSAnalysisDepth)depth progress:(DSProgressBlock)progress {
    DSProgressContext ctx{progress};
    return DSConsumeCString(ds_session_analyze_all_json(
        _session,
        static_cast<ds_analysis_depth_t>(depth),
        progress ? DSProgressTrampoline : nullptr,
        progress ? &ctx : nullptr
    ));
}

- (NSString *)listFunctionsJSON {
    return DSConsumeCString(ds_session_list_functions_json(_session));
}

- (NSString *)decompileFunctionAtVA:(uint64_t)va {
    return DSConsumeCString(ds_session_decompile_function_json(_session, va));
}

- (NSString *)cfgForFunctionAtVA:(uint64_t)va {
    return DSConsumeCString(ds_session_get_cfg_json(_session, va));
}

- (NSString *)callGraphJSON {
    return DSConsumeCString(ds_session_get_callgraph_json(_session));
}

- (NSString *)xrefsForAddress:(uint64_t)va {
    return DSConsumeCString(ds_session_get_xrefs_json(_session, va));
}

- (NSString *)deobfuscateFunctionAtVA:(uint64_t)va {
    return DSConsumeCString(ds_deobfuscate_function_json(_session, va));
}

- (NSString *)recoverSourceProjectToDir:(NSString *)outputDir format:(NSString *)format {
    return DSConsumeCString(ds_recover_source_project_json(_session, outputDir.UTF8String, format.UTF8String));
}

+ (NSString *)analyzeMachOAtPath:(NSString *)path {
    return DSConsumeCString(ds_macho_analyze_json(path.UTF8String));
}

+ (NSString *)validateBinaryAtPath:(NSString *)path {
    return DSConsumeCString(ds_binary_validate_json(path.UTF8String));
}

+ (NSString *)recoverObjectiveCAtPath:(NSString *)path {
    return DSConsumeCString(ds_objc_recover_json(path.UTF8String));
}

+ (NSString *)recoverSwiftAtPath:(NSString *)path {
    return DSConsumeCString(ds_swift_recover_json(path.UTF8String));
}

+ (NSString *)demangleSwiftSymbol:(NSString *)mangled {
    return DSConsumeCString(ds_swift_demangle(mangled.UTF8String));
}

+ (NSString *)extractStringsAtPath:(NSString *)path minLength:(NSUInteger)minLen {
    return DSConsumeCString(ds_strings_extract_json(path.UTF8String, minLen));
}

+ (NSString *)patchStringInBinary:(NSString *)inputPath
                       outputPath:(NSString *)outputPath
                       fileOffset:(uint64_t)offset
                     originalUTF8:(NSString *)orig
                  replacementUTF8:(NSString *)repl
            allowSectionExpansion:(BOOL)allowExpansion {
    return DSConsumeCString(ds_string_patch_json(
        inputPath.UTF8String,
        outputPath.UTF8String,
        offset,
        orig.UTF8String,
        repl.UTF8String,
        allowExpansion ? 1 : 0
    ));
}

+ (NSString *)patchRPathInBinary:(NSString *)inputPath outputPath:(NSString *)outputPath oldRPath:(NSString *)oldRPath newRPath:(NSString *)newRPath {
    return DSConsumeCString(ds_binary_patch_rpath_json(inputPath.UTF8String, outputPath.UTF8String, oldRPath.UTF8String, newRPath.UTF8String));
}

+ (NSString *)patchDylibDepInBinary:(NSString *)inputPath outputPath:(NSString *)outputPath oldDylib:(NSString *)oldDylib newDylib:(NSString *)newDylib {
    return DSConsumeCString(ds_binary_patch_dylib_json(inputPath.UTF8String, outputPath.UTF8String, oldDylib.UTF8String, newDylib.UTF8String));
}

+ (NSString *)disassembleBinary:(NSString *)path offset:(uint64_t)offset length:(NSUInteger)length baseVA:(uint64_t)baseVA isARM64e:(BOOL)isARM64e {
    return DSConsumeCString(ds_disassemble_range_json(path.UTF8String, offset, length, baseVA, isARM64e ? 1 : 0));
}

+ (NSString *)assembleARM64:(NSString *)asmText baseVA:(uint64_t)baseVA {
    return DSConsumeCString(ds_assemble_arm64_json(asmText.UTF8String, baseVA));
}

+ (NSString *)readHexFromBinary:(NSString *)path offset:(uint64_t)offset length:(NSUInteger)length {
    return DSConsumeCString(ds_hex_read_json(path.UTF8String, offset, length));
}

+ (NSString *)inspectHexTypesAtBinary:(NSString *)path offset:(uint64_t)offset bigEndian:(BOOL)bigEndian {
    return DSConsumeCString(ds_hex_inspect_types_json(path.UTF8String, offset, bigEndian ? 1 : 0));
}

+ (NSString *)searchHexPattern:(NSString *)pattern inBinary:(NSString *)path maxResults:(NSUInteger)maxResults {
    return DSConsumeCString(ds_hex_search_pattern_json(path.UTF8String, pattern.UTF8String, maxResults));
}

+ (NSString *)analyzeCryptoAtPath:(NSString *)path windowSize:(NSUInteger)windowSize {
    return DSConsumeCString(ds_crypto_analyze_json(path.UTF8String, windowSize));
}

+ (NSString *)cryptoTransformWithRequestJSON:(NSString *)requestJSON {
    return DSConsumeCString(ds_crypto_transform_json(requestJSON.UTF8String));
}

+ (NSString *)decodeEncodingChain:(NSData *)data maxDepth:(NSInteger)maxDepth {
    return DSConsumeCString(ds_encoding_decode_chain_json(static_cast<const char *>(data.bytes), data.length, static_cast<int>(maxDepth)));
}

+ (NSString *)compareBinary:(NSString *)pathA withBinary:(NSString *)pathB {
    return DSConsumeCString(ds_compare_binaries_json(pathA.UTF8String, pathB.UTF8String));
}

+ (NSString *)migratePatchesFrom:(NSString *)oldPath to:(NSString *)newPath patchesJSON:(NSString *)patchesJSON {
    return DSConsumeCString(ds_migrate_patches_json(oldPath.UTF8String, newPath.UTF8String, patchesJSON.UTF8String));
}

- (NSString *)analyzeCrashReport:(NSString *)reportText binaryPath:(NSString *)binaryPath {
    return DSConsumeCString(ds_crash_analyze_json(reportText.UTF8String, binaryPath ? binaryPath.UTF8String : nullptr, _session));
}

+ (NSString *)inspectArchiveAtPath:(NSString *)path {
    return DSConsumeCString(ds_archive_inspect_json(path.UTF8String));
}

+ (NSString *)extractArchiveSafely:(NSString *)path toDir:(NSString *)destDir maxBytes:(uint64_t)maxBytes {
    return DSConsumeCString(ds_archive_extract_safe_json(path.UTF8String, destDir.UTF8String, maxBytes));
}

+ (NSString *)repackDirectory:(NSString *)sourceDir toZipPath:(NSString *)zipPath {
    return DSConsumeCString(ds_archive_repack_zip_json(sourceDir.UTF8String, zipPath.UTF8String));
}

- (NSString *)universalSearchQuery:(NSString *)query filterType:(NSString *)filterType {
    return DSConsumeCString(ds_project_universal_search_json(_project, _session, query.UTF8String, filterType.UTF8String));
}

- (NSString *)semanticSearchQuery:(NSString *)query {
    return DSConsumeCString(ds_semantic_search_json(_project, _session, query.UTF8String));
}

- (NSString *)executeAIRequest:(NSString *)prompt languageHint:(NSString *)languageHint {
    return DSConsumeCString(ds_ai_execute_request_json(_session, _project, prompt.UTF8String, languageHint.UTF8String));
}

- (NSString *)executeMultimodalAgentRequestJSON:(NSString *)requestJSON {
    return DSConsumeCString(ds_ai_agent_execute_json(_session, _project, requestJSON.UTF8String));
}

- (NSString *)z3AnalyzeFunctionAtVA:(uint64_t)va {
    return DSConsumeCString(ds_z3_analyze_function_json(_session, va));
}

+ (NSString *)fingerprintImageAtPath:(NSString *)imagePath {
    return DSConsumeCString(ds_image_fingerprint_json(imagePath.UTF8String));
}

+ (NSString *)discoverResourcesAtPath:(NSString *)targetPath {
    return DSConsumeCString(ds_resource_discover_json(targetPath.UTF8String));
}

+ (NSString *)replaceImageInTarget:(NSString *)targetPath
              withReplacementImage:(NSString *)replacementImagePath
                        outputPath:(NSString *)outputPath
                         hintQuery:(NSString *)hintQuery
                        autoSelect:(BOOL)autoSelect {
    return DSConsumeCString(ds_resource_replace_image_json(
        targetPath.UTF8String,
        replacementImagePath.UTF8String,
        outputPath.UTF8String,
        hintQuery.UTF8String,
        autoSelect ? 1 : 0
    ));
}

+ (NSString *)editColorInFile:(NSString *)inputPath
                   outputPath:(NSString *)outputPath
                oldColorOrHint:(NSString *)oldColor
                  newColorSpec:(NSString *)newColorSpec {
    return DSConsumeCString(ds_resource_edit_color_json(
        inputPath.UTF8String,
        outputPath.UTF8String,
        oldColor.UTF8String,
        newColorSpec.UTF8String
    ));
}

+ (NSString *)editPlistOrResourceAtPath:(NSString *)filePath
                             outputPath:(NSString *)outputPath
                                    key:(NSString *)key
                               newValue:(NSString *)newValue {
    return DSConsumeCString(ds_resource_edit_plist_json(
        filePath.UTF8String,
        outputPath.UTF8String,
        key.UTF8String,
        newValue.UTF8String
    ));
}

+ (NSString *)batchProcessBinary:(NSString *)inputPath
                      outputPath:(NSString *)outputPath
                  operationsJSON:(NSString *)operationsJSON {
    return DSConsumeCString(ds_batch_process_json(
        inputPath.UTF8String,
        outputPath.UTF8String,
        operationsJSON.UTF8String
    ));
}

+ (NSString *)loadLocalLLMModelAtPath:(NSString *)ggufPath contextSize:(NSInteger)nCtx threads:(NSInteger)nThreads gpuLayers:(NSInteger)nGpuLayers {
    return DSConsumeCString(ds_llm_load_model_json(
        ggufPath.UTF8String,
        static_cast<int>(nCtx),
        static_cast<int>(nThreads),
        static_cast<int>(nGpuLayers)
    ));
}

+ (NSString *)unloadLocalLLMModel {
    return DSConsumeCString(ds_llm_unload_model_json());
}

+ (NSString *)localLLMStatusJSON {
    return DSConsumeCString(ds_llm_status_json());
}

+ (NSString *)generateWithLocalLLMSystem:(NSString *)systemPrompt userPrompt:(NSString *)userPrompt maxTokens:(NSInteger)maxTokens temperature:(float)temperature {
    return DSConsumeCString(ds_llm_generate_json(
        systemPrompt.UTF8String,
        userPrompt.UTF8String,
        static_cast<int>(maxTokens),
        temperature
    ));
}

@end
