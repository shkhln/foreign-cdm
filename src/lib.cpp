#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <fcntl.h>
#include <dlfcn.h>
#include <spawn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <kj/main.h>
#include <kj/map.h>
#include <capnp/rpc-twoparty.h>
#include <cdm/content_decryption_module.h>
#include "cdm.capnp.h"
#include "config.h"
#include "debug.h"
#include "util.h"

static uint32_t write_input_buffer(const cdm::InputBuffer_2& source, XAlloc& allocator) {

  auto data = allocator.allocate(source.data_size);
  memcpy(data, source.data, source.data_size);

  auto key_id = allocator.allocate(source.key_id_size);
  memcpy(key_id, source.key_id, source.key_id_size);

  auto iv = allocator.allocate(source.iv_size);
  memcpy(iv, source.iv, source.iv_size);

  auto subsamples = allocator.allocate(sizeof(cdm::SubsampleEntry) * source.num_subsamples);
  memcpy(subsamples, source.subsamples, sizeof(cdm::SubsampleEntry) * source.num_subsamples);

  auto input_buffer = reinterpret_cast<cdm::InputBuffer_2*>(allocator.allocate(sizeof(cdm::InputBuffer_2)));
  memcpy(input_buffer, &source, sizeof(cdm::InputBuffer_2));

  input_buffer->data       = reinterpret_cast<uint8_t*>(allocator.getOffset(data));
  input_buffer->key_id     = reinterpret_cast<uint8_t*>(allocator.getOffset(key_id));
  input_buffer->iv         = reinterpret_cast<uint8_t*>(allocator.getOffset(iv));
  input_buffer->subsamples = reinterpret_cast<cdm::SubsampleEntry*>(allocator.getOffset(subsamples));

  return allocator.getOffset(reinterpret_cast<uint8_t*>(input_buffer));
}

static thread_local kj::AsyncIoContext io = kj::setupAsyncIo();

static thread_local kj::TaskSet tasks([]() -> kj::TaskSet::ErrorHandler& {
  class ErrorHandlerImpl: public kj::TaskSet::ErrorHandler {
  public:
    void taskFailed(kj::Exception&& exception) override {
      KJ_LOG(ERROR, "request failed", exception);
    }
  };
  static ErrorHandlerImpl errorHandler;
  return errorHandler;
}());

static thread_local CdmProxy::Client* cdm_client = nullptr;
static thread_local bool waiting = false;

static void wait_for_tasks() {

  KJ_ASSERT(cdm_client != nullptr);
  KJ_ASSERT(!waiting);

  waiting = true;

  do {
    tasks.onEmpty().wait(io.waitScope);
    cdm_client->syncRequest().send().wait(io.waitScope);
  } while (!tasks.isEmpty());

  waiting = false;
}

class CdmWrapper: public cdm::ContentDecryptionModule_11 {

  pid_t                              m_worker_pid;
  kj::Own<kj::AsyncCapabilityStream> m_stream;
  kj::Own<capnp::TwoPartyClient>     m_client;
  CdmProxy::Client                   m_cdm;
  cdm::Host_11*                      m_host;
  XAlloc                             m_allocator;
  void*                              m_decrypted_buffers;

public:

  void Initialize(bool allow_distinctive_identifier, bool allow_persistent_state, bool use_hw_secure_codecs) override {
    TRACK_ENTRY(allow_distinctive_identifier, allow_persistent_state, use_hw_secure_codecs);

    cdm_client = &m_cdm;

    auto request = m_cdm.initializeRequest();
    request.setAllowDistinctiveIdentifier(allow_distinctive_identifier);
    request.setAllowPersistentState(allow_persistent_state);
    request.setUseHwSecureCodecs(use_hw_secure_codecs);
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void GetStatusForPolicy(uint32_t promise_id, const cdm::Policy& policy) override {
    TRACK_ENTRY(promise_id, policy.min_hdcp_version);

    auto request = m_cdm.getStatusForPolicyRequest();
    request.setPromiseId(promise_id);
    request.getPolicy().setMinHdcpVersion(policy.min_hdcp_version);
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void SetServerCertificate(uint32_t promise_id, const uint8_t* server_certificate_data, uint32_t server_certificate_data_size) override {
    TRACK_ENTRY(promise_id, server_certificate_data, server_certificate_data_size);

    auto request = m_cdm.setServerCertificateRequest();
    request.setPromiseId(promise_id);
    request.setServerCertificateData(kj::arrayPtr(server_certificate_data, server_certificate_data_size));
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void CreateSessionAndGenerateRequest(
    uint32_t promise_id, cdm::SessionType session_type, cdm::InitDataType init_data_type, const uint8_t* init_data, uint32_t init_data_size) override {
    TRACK_ENTRY(promise_id, session_type, init_data_type, init_data, init_data_size);

    auto request = m_cdm.createSessionAndGenerateRequestRequest();
    request.setPromiseId(promise_id);
    request.setSessionType(session_type);
    request.setInitDataType(init_data_type);
    request.setInitData(kj::arrayPtr(init_data, init_data_size));
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void LoadSession(uint32_t promise_id, cdm::SessionType session_type, const char* session_id, uint32_t session_id_size) override {
    KJ_UNIMPLEMENTED("LoadSession");
  }

  void UpdateSession(uint32_t promise_id, const char* session_id, uint32_t session_id_size, const uint8_t* response, uint32_t response_size) override {
    TRACK_ENTRY(promise_id, session_id, session_id_size, response, response_size);

    auto request = m_cdm.updateSessionRequest();
    request.setPromiseId(promise_id);
    request.setSessionId(kj::StringPtr(session_id, session_id_size));
    request.setResponse(kj::arrayPtr(response, response_size));
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void CloseSession(uint32_t promise_id, const char* session_id, uint32_t session_id_size) override {
    TRACK_ENTRY(promise_id, session_id, session_id_size);

    auto request = m_cdm.closeSessionRequest();
    request.setPromiseId(promise_id);
    request.setSessionId(kj::StringPtr(session_id, session_id_size));
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void RemoveSession(uint32_t promise_id, const char* session_id, uint32_t session_id_size) override {
    KJ_UNIMPLEMENTED("RemoveSession");
  }

  void TimerExpired(void* context) override {
    TRACK_ENTRY(context);

    auto request = m_cdm.timerExpiredRequest();
    request.setContext(reinterpret_cast<uint64_t>(context));
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  cdm::Status Decrypt(const cdm::InputBuffer_2& encrypted_buffer, cdm::DecryptedBlock* decrypted_buffer) override {
    TRACK_ENTRY(&encrypted_buffer, decrypted_buffer);

    KJ_ASSERT(decrypted_buffer->DecryptedBuffer() == nullptr);

    auto request = m_cdm.decryptRequest();
    request.setEncryptedBufferOffset(write_input_buffer(encrypted_buffer, m_allocator));

    waiting       = true;
    auto response = request.send().wait(io.waitScope);
    waiting       = false;
    auto status   = static_cast<cdm::Status>(response.getStatus());

    m_allocator.forget();

    if (status == cdm::kSuccess) {

      auto source = response.getDecryptedBuffer();

      auto offset = source.getBuffer().getOffset();
      auto size   = source.getBuffer().getSize();

      KJ_ASSERT(offset + size < SHMEM_ARENA_SIZE);

      auto buffer = m_host->Allocate(size);
      buffer->SetSize(size);

      memcpy(buffer->Data(), reinterpret_cast<uint8_t*>(m_decrypted_buffers) + offset, size);

      decrypted_buffer->SetDecryptedBuffer(buffer);
      decrypted_buffer->SetTimestamp(source.getTimestamp());
    }

    // we don't wait for callbacks here, just like in DecryptAndDecodeFrame

    TRACK_EXIT(status);
    return status;
  }

  cdm::Status InitializeAudioDecoder(const cdm::AudioDecoderConfig_2& audio_decoder_config) override {
    KJ_UNIMPLEMENTED("InitializeAudioDecoder");
  }

  cdm::Status InitializeVideoDecoder(const cdm::VideoDecoderConfig_2& video_decoder_config) override {
    TRACK_ENTRY();

    auto request = m_cdm.initializeVideoDecoderRequest();
    {
      auto req_video_decoder_config = request.getVideoDecoderConfig();
      req_video_decoder_config.setCodec  (video_decoder_config.codec);
      req_video_decoder_config.setProfile(video_decoder_config.profile);
      req_video_decoder_config.setFormat (video_decoder_config.format);
      {
        auto req_coded_size = req_video_decoder_config.getCodedSize();
        req_coded_size.setWidth (video_decoder_config.coded_size.width);
        req_coded_size.setHeight(video_decoder_config.coded_size.height);
      }
      req_video_decoder_config.setExtraData(kj::arrayPtr(video_decoder_config.extra_data, video_decoder_config.extra_data_size));
      req_video_decoder_config.setEncryptionScheme(static_cast<uint32_t>(video_decoder_config.encryption_scheme));
    }
    waiting       = true;
    auto response = request.send().wait(io.waitScope);
    waiting       = false;
    auto status   = static_cast<cdm::Status>(response.getStatus());

    wait_for_tasks();

    TRACK_EXIT(status);
    return status;
  }

  void DeinitializeDecoder(cdm::StreamType decoder_type) override {
    TRACK_ENTRY(decoder_type);

    auto request = m_cdm.deinitializeDecoderRequest();
    request.setDecoderType(decoder_type);
    tasks.add(request.send().ignoreResult());

    wait_for_tasks();

    TRACK_EXIT();
  }

  void ResetDecoder(cdm::StreamType decoder_type) override {
    TRACK_ENTRY(decoder_type);

    auto request = m_cdm.resetDecoderRequest();
    request.setDecoderType(decoder_type);
    tasks.add(request.send().ignoreResult());

    // CDM calls Host::ReportMetrics in response
    wait_for_tasks();

    TRACK_EXIT();
  }

  cdm::Status DecryptAndDecodeFrame(const cdm::InputBuffer_2& encrypted_buffer, cdm::VideoFrame* video_frame) override {
    TRACK_ENTRY(&encrypted_buffer, video_frame);

    KJ_ASSERT(video_frame->FrameBuffer() == nullptr);

    auto request = m_cdm.decryptAndDecodeFrameRequest();
    request.setEncryptedBufferOffset(write_input_buffer(encrypted_buffer, m_allocator));

    waiting       = true;
    auto response = request.send().wait(io.waitScope);
    waiting       = false;
    auto status   = static_cast<cdm::Status>(response.getStatus());

    m_allocator.forget();

    if (status == cdm::kSuccess) {

      auto source = response.getVideoFrame();

      auto offset = source.getFrameBuffer().getOffset();
      auto size   = source.getFrameBuffer().getSize();

      KJ_ASSERT(offset + size < SHMEM_ARENA_SIZE);

      video_frame->SetFormat(static_cast<cdm::VideoFormat>(source.getFormat()));
      video_frame->SetSize(cdm::Size { .width = source.getSize().getWidth(), .height = source.getSize().getHeight() });

      auto framebuffer = m_host->Allocate(size);
      framebuffer->SetSize(size);

      memcpy(framebuffer->Data(), reinterpret_cast<uint8_t*>(m_decrypted_buffers) + offset, size);

      video_frame->SetFrameBuffer(framebuffer);

      video_frame->SetPlaneOffset(cdm::kYPlane, source.getKYPlaneOffset());
      video_frame->SetPlaneOffset(cdm::kUPlane, source.getKUPlaneOffset());
      video_frame->SetPlaneOffset(cdm::kVPlane, source.getKVPlaneOffset());

      video_frame->SetStride(cdm::kYPlane, source.getKYPlaneStride());
      video_frame->SetStride(cdm::kUPlane, source.getKUPlaneStride());
      video_frame->SetStride(cdm::kVPlane, source.getKVPlaneStride());

      video_frame->SetTimestamp(source.getTimestamp());
    }

    // CDM occasionally calls Host::OnExpirationChange, we don't specifically wait for it —
    // presumably it's not a big deal if we receive it on the next Decode* call

    TRACK_EXIT(status);
    return status;
  }

  cdm::Status DecryptAndDecodeSamples(const cdm::InputBuffer_2& encrypted_buffer, cdm::AudioFrames* audio_frames) override {
    KJ_UNIMPLEMENTED("DecryptAndDecodeSamples");
  }

  void OnPlatformChallengeResponse(const cdm::PlatformChallengeResponse& response) override {
    KJ_UNIMPLEMENTED("OnPlatformChallengeResponse");
  }

  void OnQueryOutputProtectionStatus(cdm::QueryResult result, uint32_t link_mask, uint32_t output_protection_mask) override {
    TRACK_ENTRY(result, link_mask, output_protection_mask);

    auto request = m_cdm.onQueryOutputProtectionStatusRequest();
    request.setResult(result);
    request.setLinkMask(link_mask);
    request.setOutputProtectionMask(output_protection_mask);
    tasks.add(request.send().ignoreResult());

    if (!waiting) {
      wait_for_tasks();
    }

    TRACK_EXIT();
  }

  void OnStorageId(uint32_t version, const uint8_t* storage_id, uint32_t storage_id_size) override {
    TRACK_ENTRY(version, storage_id, storage_id_size);

    auto request = m_cdm.onStorageIdRequest();
    request.setVersion(version);
    request.setStorageId(kj::arrayPtr(storage_id, storage_id_size));
    tasks.add(request.send().ignoreResult());

    if (!waiting) {
      wait_for_tasks();
    }

    TRACK_EXIT();
  }

  void Destroy() override {
    KJ_DLOG(INFO, "Destroy");
    delete this;
    //TODO: fix this
    //~ int status;
    //~ KJ_SYSCALL(waitpid(m_worker_pid, &status, 0));
  }

  CdmWrapper(pid_t worker_pid, kj::Own<kj::AsyncCapabilityStream> stream, kj::Own<capnp::TwoPartyClient> client,
    CdmProxy::Client cdm, cdm::Host_11* host, XAlloc allocator, void* decrypted_buffers) :
      m_worker_pid(worker_pid), m_stream(kj::mv(stream)), m_client(kj::mv(client)),
        m_cdm(kj::mv(cdm)), m_host(host), m_allocator(kj::mv(allocator)), m_decrypted_buffers(decrypted_buffers) {}

  ~CdmWrapper() noexcept override {
    if (munmap(m_decrypted_buffers, SHMEM_ARENA_SIZE) == -1) {
      KJ_LOG(ERROR, "munmap failed", strerror(errno));
    }
  }
};

class FileIOClientWrapper: public cdm::FileIOClient {

  FileIOClientProxy::Client m_client;

public:

  void OnOpenComplete(cdm::FileIOClient::Status status) override {
    TRACK_ENTRY(static_cast<uint32_t>(status));

    auto request = m_client.onOpenCompleteRequest();
    request.setStatus(static_cast<uint32_t>(status));
    tasks.add(request.send().ignoreResult());

    if (!waiting) {
      wait_for_tasks();
    }

    TRACK_EXIT();
  }

  void OnReadComplete(cdm::FileIOClient::Status status, const uint8_t* data, uint32_t data_size) override {
    TRACK_ENTRY(static_cast<uint32_t>(status), data, data_size);

    auto request = m_client.onReadCompleteRequest();
    request.setStatus(static_cast<uint32_t>(status));
    request.setData(kj::arrayPtr(data, data_size));
    tasks.add(request.send().ignoreResult());

    if (!waiting) {
      wait_for_tasks();
    }

    TRACK_EXIT();
  }

  void OnWriteComplete(cdm::FileIOClient::Status status) override {
    TRACK_ENTRY(static_cast<uint32_t>(status));

    auto request = m_client.onWriteCompleteRequest();
    request.setStatus(static_cast<uint32_t>(status));
    tasks.add(request.send().ignoreResult());

    if (!waiting) {
      wait_for_tasks();
    }

    TRACK_EXIT();
  }

  FileIOClientWrapper(FileIOClientProxy::Client&& client) : m_client(client) {}

  ~FileIOClientWrapper() noexcept override = default;
};

class HostProxyImpl final: public HostProxy::Server {

  cdm::Host_11* m_host;
  kj::HashMap<uint32_t, kj::Tuple<cdm::FileIO*, FileIOClientWrapper*>> m_files;

public:

  kj::Promise<void> setTimer(SetTimerContext context) override {
    TRACK_ENTRY(context.getParams());
    auto delay_ms = context.getParams().getDelayMs();
    auto context_ = reinterpret_cast<void*>(context.getParams().getContext());
    m_host->SetTimer(delay_ms, context_);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onInitialized(OnInitializedContext context) override {
    TRACK_ENTRY(context.getParams());
    auto success = context.getParams().getSuccess();
    m_host->OnInitialized(success);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onResolveKeyStatusPromise(OnResolveKeyStatusPromiseContext context) override {
    TRACK_ENTRY(context.getParams());
    auto promise_id = context.getParams().getPromiseId();
    auto key_status = context.getParams().getKeyStatus();
    m_host->OnResolveKeyStatusPromise(promise_id, static_cast<cdm::KeyStatus>(key_status));
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onResolveNewSessionPromise(OnResolveNewSessionPromiseContext context) override {
    TRACK_ENTRY(context.getParams());
    auto promise_id = context.getParams().getPromiseId();
    auto session_id = context.getParams().getSessionId();
    m_host->OnResolveNewSessionPromise(promise_id, session_id.begin(), session_id.size());
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onResolvePromise(OnResolvePromiseContext context) override {
    TRACK_ENTRY(context.getParams());
    auto promise_id = context.getParams().getPromiseId();
    m_host->OnResolvePromise(promise_id);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onRejectPromise(OnRejectPromiseContext context) override {
    TRACK_ENTRY(context.getParams());
    auto promise_id    = context.getParams().getPromiseId();
    auto exception     = context.getParams().getException();
    auto system_code   = context.getParams().getSystemCode();
    auto error_message = context.getParams().getErrorMessage();
    m_host->OnRejectPromise(promise_id, static_cast<cdm::Exception>(exception), system_code, error_message.begin(), error_message.size());
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onSessionMessage(OnSessionMessageContext context) override {
    TRACK_ENTRY(context.getParams());
    auto session_id   = context.getParams().getSessionId();
    auto message_type = context.getParams().getMessageType();
    auto message      = context.getParams().getMessage();
    m_host->OnSessionMessage(session_id.begin(), session_id.size(), static_cast<cdm::MessageType>(message_type), message.begin(), message.size());
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onSessionKeysChange(OnSessionKeysChangeContext context) override {
    TRACK_ENTRY(context.getParams());

    auto session_id                = context.getParams().getSessionId();
    auto has_additional_usable_key = context.getParams().getHasAdditionalUsableKey();

    auto keys_info = kj::heapArray<cdm::KeyInformation>(context.getParams().getKeysInfo().size());
    for (uint32_t i = 0; i < keys_info.size(); i++) {
      keys_info[i].key_id      = context.getParams().getKeysInfo()[i].getKeyId().begin();
      keys_info[i].key_id_size = context.getParams().getKeysInfo()[i].getKeyId().size();
      keys_info[i].status      = static_cast<cdm::KeyStatus>(context.getParams().getKeysInfo()[i].getStatus());
      keys_info[i].system_code = context.getParams().getKeysInfo()[i].getSystemCode();
    }

    m_host->OnSessionKeysChange(session_id.begin(), session_id.size(), has_additional_usable_key, keys_info.begin(), keys_info.size());

    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onExpirationChange(OnExpirationChangeContext context) override {
    TRACK_ENTRY(context.getParams());
    auto session_id      = context.getParams().getSessionId();
    auto new_expiry_time = context.getParams().getNewExpiryTime();
    m_host->OnExpirationChange(session_id.begin(), session_id.size(), new_expiry_time);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> onSessionClosed(OnSessionClosedContext context) override {
    TRACK_ENTRY(context.getParams());
    auto session_id = context.getParams().getSessionId();
    m_host->OnSessionClosed(session_id.begin(), session_id.size());
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> queryOutputProtectionStatus(QueryOutputProtectionStatusContext context) override {
    TRACK_ENTRY(context.getParams());
    m_host->QueryOutputProtectionStatus();
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> requestStorageId(RequestStorageIdContext context) override {
    TRACK_ENTRY(context.getParams());
    auto version = context.getParams().getVersion();
    m_host->RequestStorageId(version);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> reportMetrics(ReportMetricsContext context) override {
    TRACK_ENTRY(context.getParams());
    auto metric_name = static_cast<cdm::MetricName>(context.getParams().getMetricName());
    auto value       = context.getParams().getValue();
    m_host->ReportMetrics(metric_name, value);
    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> openFile(OpenFileContext context) override {
    TRACK_ENTRY(context.getParams());

    auto file_id        = context.getParams().getFileId();
    auto file_name      = context.getParams().getFileName();
    auto file_io_client = context.getParams().getClient();

    auto wrapper = new FileIOClientWrapper(kj::mv(file_io_client));
    auto file_io = m_host->CreateFileIO(wrapper);
    if (file_io != nullptr) {
      m_files.insert(file_id, kj::tuple(file_io, wrapper));
      file_io->Open(file_name.begin(), file_name.size());
    } else {
      KJ_LOG(ERROR, "CreateFileIO failed", file_id, file_name);
    }

    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> readFile(ReadFileContext context) override {
    TRACK_ENTRY(context.getParams());

    auto file_id = context.getParams().getFileId();

    KJ_IF_MAYBE(value, m_files.find(file_id)) {
      auto file_io = kj::get<0>(*value);
      file_io->Read();
    } else {
      KJ_LOG(ERROR, "unknown file id", file_id);
    }

    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> writeFile(WriteFileContext context) override {
    TRACK_ENTRY(context.getParams());

    auto file_id = context.getParams().getFileId();
    auto data    = context.getParams().getData();

    KJ_IF_MAYBE(value, m_files.find(file_id)) {
      auto file_io = kj::get<0>(*value);
      file_io->Write(data.begin(), data.size());
    } else {
      KJ_LOG(ERROR, "unknown file id", file_id);
    }

    TRACK_EXIT();
    return kj::READY_NOW;
  }

  kj::Promise<void> closeFile(CloseFileContext context) override {
    TRACK_ENTRY(context.getParams());

    auto file_id = context.getParams().getFileId();

    KJ_IF_MAYBE(value, m_files.find(file_id)) {
      KJ_ASSERT(m_files.erase(file_id));
      auto file_io = kj::get<0>(*value);
      file_io->Close();
      auto wrapper = kj::get<1>(*value);
      delete wrapper;
    } else {
      KJ_LOG(ERROR, "unknown file id", file_id);
    }

    TRACK_EXIT();
    return kj::READY_NOW;
  }

  HostProxyImpl(cdm::Host_11* host) : m_host(host) {}

  ~HostProxyImpl() noexcept {
    for (auto& entry : m_files) {
      auto file_id = entry.key;
      KJ_LOG(ERROR, "found unclosed FileIO on CDM host shutdown", file_id);
      auto file_io = kj::get<0>(entry.value);
      file_io->Close();
      auto wrapper = kj::get<1>(entry.value);
      delete wrapper;
    }
  };
};

__attribute__((constructor))
static void init() {
  if (getenv("FCDM_LOG_INFO") != nullptr) {
    kj::TopLevelProcessContext context("");
    context.increaseLoggingVerbosity();
  }
}

CDM_API void INITIALIZE_CDM_MODULE() {
  // do nothing
}

CDM_API void DeinitializeCdmModule() {
  // do nothing
}

static pid_t spawn_worker(int sockets[2]) {

  char* bindir_path = getenv("FCDM_BINDIR_PATH");
  if (bindir_path == nullptr) {
    KJ_LOG(FATAL, "FCDM_BINDIR_PATH is not set");
    return -1;
  }

  KJ_SYSCALL(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets));
  KJ_SYSCALL(fcntl(sockets[0], F_SETFD, FD_CLOEXEC));

  char socket_fd_str[11];
  snprintf(socket_fd_str, sizeof(socket_fd_str), "%d", sockets[1]);

#ifndef DISABLE_FCDM_JAIL
  auto process_path = kj::str(bindir_path, "/fcdm-jail");
  const char* const args[] = {
    "fcdm-jail",
    socket_fd_str,
    nullptr
  };
  KJ_SYSCALL(setenv("FCDM_WORKER_PATH", kj::str(bindir_path, "/fcdm-worker").cStr(), 1));
#else
  auto process_path = kj::str(bindir_path, "/fcdm-worker");
  const char* const args[] = {
    "fcdm-worker",
    socket_fd_str,
    nullptr
  };
#endif

  extern char** environ;

  pid_t pid;
  int err = posix_spawn(&pid, process_path.cStr(), nullptr, nullptr, const_cast<char* const*>(args), environ);
  if (err == 0) {
    KJ_LOG(INFO, "started process", pid);
    return pid;
  } else {
    KJ_LOG(FATAL, "unable to start", process_path, strerror(errno));
    KJ_SYSCALL(close(sockets[0]));
    KJ_SYSCALL(close(sockets[1]));
    return -1;
  }
}

//TODO: is it safe to throw exceptions here?
CDM_API void* CreateCdmInstance(int cdm_interface_version, const char* key_system, uint32_t key_system_size, GetCdmHostFunc get_cdm_host_func, void* user_data) {

  KJ_DLOG(INFO, "CreateCdmInstance", cdm_interface_version, key_system, key_system_size, reinterpret_cast<void*>(get_cdm_host_func), user_data);

  int sockets[2];
  pid_t pid = spawn_worker(sockets);
  if (pid == -1) {
    return nullptr;
  }

  KJ_DLOG(INFO, "CreateCdmInstance", sockets[0], sockets[1]);

  //TODO: who is supposed to close sockets[0]?
  KJ_SYSCALL(close(sockets[1]));

  auto stream = io.lowLevelProvider->wrapUnixSocketFd(sockets[0]);
  auto client = kj::heap<capnp::TwoPartyClient>(*stream, 1 /* maxFdsPerMessage */);
  auto worker = client.get()->bootstrap().castAs<CdmWorker>();

  auto host = reinterpret_cast<cdm::Host_11*>(get_cdm_host_func(cdm_interface_version, user_data));
  KJ_ASSERT(host != nullptr);

  auto request = worker.createCdmInstanceRequest();
  request.setCdmInterfaceVersion(cdm_interface_version);
  request.setKeySystem(kj::StringPtr(key_system, key_system_size));
  request.setHostProxy(kj::heap<HostProxyImpl>(host));

  auto response = request.send().wait(io.waitScope);

  auto cdm = response.getCdmProxy();

  int memfd = KJ_ASSERT_NONNULL(cdm.getFd().wait(io.waitScope));
  KJ_DLOG(INFO, memfd);

  XAlloc allocator(memfd, SHMEM_ARENA_SIZE, 0);

  long page_size;
  KJ_SYSCALL(page_size = sysconf(_SC_PAGESIZE));

  void* decrypted_buffers = mmap(nullptr, SHMEM_ARENA_SIZE, PROT_READ, MAP_SHARED, memfd, SHMEM_ARENA_SIZE + page_size);
  if (decrypted_buffers == MAP_FAILED) {
    KJ_FAIL_SYSCALL("mmap", errno);
  }

  return reinterpret_cast<void*>(new CdmWrapper(pid, kj::mv(stream), kj::mv(client), kj::mv(cdm), host, kj::mv(allocator), decrypted_buffers));
}

CDM_API const char* GetCdmVersion() {

  KJ_DLOG(INFO, "GetCdmVersion");

  static thread_local char* version = nullptr;
  if (version == nullptr) {

    int sockets[2];
    pid_t pid = spawn_worker(sockets);
    if (pid == -1) {
      return nullptr;
    }

    KJ_DLOG(INFO, "GetCdmVersion", sockets[0], sockets[1]);

    {
      KJ_DEFER(KJ_SYSCALL(close(sockets[0])));
      KJ_DEFER(KJ_SYSCALL(close(sockets[1])));

      auto stream = io.lowLevelProvider->wrapUnixSocketFd(sockets[0]);
      capnp::TwoPartyClient client(*stream, 1 /* maxFdsPerMessage */);

      auto worker   = client.bootstrap().castAs<CdmWorker>();
      auto request  = worker.getCdmVersionRequest();
      auto response = request.send().wait(io.waitScope);

      version = strdup(response.getVersion().cStr());
    }

    int status;
    KJ_SYSCALL(waitpid(pid, &status, 0));
  }

  KJ_LOG(INFO, version);

  return version;
}
