#include <jni.h>
#include <vulkan/vulkan.h>
#include <sys/auxv.h>
#include <asm/hwcap.h>
#include <unistd.h>
#include <dlfcn.h>
#include <adrenotools/driver.h>
#include <string>
#include <vector>

// The probe owns its temporary instance, never the game's instance or device.
namespace {
struct Info {
    std::string gpu, api, driver, error;
    bool adreno = false;
    bool turnip = false;
};
std::string active;
void *systemVulkan() {
    static void *handle = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    return handle;
}
struct Instance {
    VkInstance value{};
    PFN_vkDestroyInstance destroy{};
    ~Instance() { if (value && destroy) destroy(value, nullptr); }
};

Info inspect(void *handle) {
    Info info;
    auto fail = [&](const char *why) { info.error = why; return info; };
    if (!handle) return fail("Vulkan loader unavailable");
    auto proc = (PFN_vkGetInstanceProcAddr)dlsym(handle,"vkGetInstanceProcAddr");
    if (!proc || !dlsym(handle,"vkGetDeviceProcAddr")) return fail("Vulkan entry points unavailable");
    auto version = (PFN_vkEnumerateInstanceVersion)proc(nullptr,"vkEnumerateInstanceVersion");
    auto create = (PFN_vkCreateInstance)proc(nullptr,"vkCreateInstance");
    uint32_t api = VK_API_VERSION_1_0;
    if (version && version(&api) != VK_SUCCESS) return fail("Vulkan loader query failed");
    VkApplicationInfo app{VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.apiVersion = api < VK_API_VERSION_1_3 ? api : VK_API_VERSION_1_3;
    VkInstanceCreateInfo ci{VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ci.pApplicationInfo = &app;
    const char* extensions[] = {"VK_KHR_surface","VK_KHR_android_surface"};
    ci.enabledExtensionCount = 2;
    ci.ppEnabledExtensionNames = extensions;
    Instance inst;
    if (!create || create(&ci,nullptr,&inst.value) != VK_SUCCESS) return fail("Vulkan Android surface unavailable");
#define GET(name) (PFN_##name)proc(inst.value,#name)
    inst.destroy = GET(vkDestroyInstance);
    auto enumerate = GET(vkEnumeratePhysicalDevices);
    auto getProps = GET(vkGetPhysicalDeviceProperties);
    auto props2 = GET(vkGetPhysicalDeviceProperties2);
    auto formats = GET(vkGetPhysicalDeviceFormatProperties);
    auto queues = GET(vkGetPhysicalDeviceQueueFamilyProperties);
    auto ext = GET(vkEnumerateDeviceExtensionProperties);
#undef GET
    uint32_t count=0;
    if (!enumerate || !getProps || !formats || !queues || !ext ||
        enumerate(inst.value,&count,nullptr)!=VK_SUCCESS || !count) return fail("No Vulkan GPU");
    std::vector<VkPhysicalDevice> devices(count);
    if (enumerate(inst.value,&count,devices.data())!=VK_SUCCESS || !count) return fail("GPU query failed");
    auto dev=devices.front();
    VkPhysicalDeviceProperties p{};
    getProps(dev,&p);
    info.gpu=p.deviceName;
    info.adreno=p.vendorID==0x5143 || info.gpu.find("Adreno")!=std::string::npos;
    uint32_t v=p.apiVersion;
    info.api=std::to_string(VK_API_VERSION_MAJOR(v))+"."+std::to_string(VK_API_VERSION_MINOR(v))+"."+std::to_string(VK_API_VERSION_PATCH(v));
    info.driver=std::to_string(p.driverVersion);
    if (v<VK_API_VERSION_1_3 || api<VK_API_VERSION_1_3 || !props2) return fail("Vulkan 1.3 required");
    VkPhysicalDeviceDriverProperties driver{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES};
    VkPhysicalDeviceProperties2 props{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,&driver};
    props2(dev,&props);
    info.turnip=driver.driverID==VK_DRIVER_ID_MESA_TURNIP;
    info.driver=std::string(driver.driverName)+" "+driver.driverInfo+" ("+info.driver+")";
    if (!(getauxval(AT_HWCAP)&HWCAP_ATOMICS)) return fail("ARM LSE required by AOT");
    queues(dev,&count,nullptr);
    std::vector<VkQueueFamilyProperties> families(count);
    queues(dev,&count,families.data());
    bool combined=false;
    for (auto &q:families) if (q.queueCount && (q.queueFlags&3)==3) combined=true;
    if (!combined) return fail("Graphics + compute queue unavailable");
    if (ext(dev,nullptr,&count,nullptr)!=VK_SUCCESS) return fail("Vulkan extension query failed");
    std::vector<VkExtensionProperties> exts(count);
    if (ext(dev,nullptr,&count,exts.data())!=VK_SUCCESS) return fail("Vulkan extension query failed");
    bool swap=false;
    for (auto &e:exts) if (std::string(e.extensionName)==VK_KHR_SWAPCHAIN_EXTENSION_NAME) swap=true;
    if (!swap) return fail("VK_KHR_swapchain unavailable");
    for (auto fmt:{VK_FORMAT_R8G8B8A8_UNORM,VK_FORMAT_R16G16B16A16_SFLOAT}) {
        VkFormatProperties f{};
        formats(dev,fmt,&f);
        const auto required=VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT|VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT;
        if ((f.optimalTilingFeatures&required)!=required) return fail("BCn storage image format unavailable");
    }
    return info;
}

std::string quote(const std::string &value) {
    std::string result="\"";
    for (unsigned char c:value) {
        if (c=='"' || c=='\\') result+='\\';
        result+=c>=32 && c<127 ? c : ' ';
    }
    return result+'"';
}
std::string chars(JNIEnv *env,jstring text) {
    const char *s=env->GetStringUTFChars(text,nullptr);
    if (!s) return {};
    std::string copy(s);
    env->ReleaseStringUTFChars(text,s);
    return copy;
}
}

extern "C" JNIEXPORT jstring JNICALL Java_ch_zp_port_NativeBridge_nativeProbe(JNIEnv *env,jclass) {
    auto info=inspect(systemVulkan());
    long page=sysconf(_SC_PAGESIZE);
    std::string result="{\"gpu\":"+quote(info.gpu)+",\"api\":"+quote(info.api)+",\"driver\":"+quote(info.driver)+
        ",\"error\":"+quote(info.error)+",\"adreno\":"+(info.adreno?"true":"false")+
        ",\"lse\":"+((getauxval(AT_HWCAP)&HWCAP_ATOMICS)?"true":"false")+
        ",\"page\":"+std::to_string(page)+",\"ram\":"+std::to_string(page*sysconf(_SC_PHYS_PAGES))+"}";
    return env->NewStringUTF(result.c_str());
}

// Called once on the game thread. Keep the chosen loader alive until process exit.
extern "C" JNIEXPORT jlong JNICALL Java_ch_zp_port_NativeBridge_nativeOpenDriver(
        JNIEnv *env,jclass,jstring hooks,jstring dir,jstring name) {
    bool custom=dir!=nullptr;
    void *handle=nullptr;
    if (custom) {
        void *tools=dlopen("libadrenotools.so",RTLD_NOW|RTLD_LOCAL);
        auto open=tools ? reinterpret_cast<decltype(&adrenotools_open_libvulkan)>(
            dlsym(tools,"adrenotools_open_libvulkan")) : nullptr;
        if (open) handle=open(RTLD_NOW|RTLD_LOCAL,ADRENOTOOLS_DRIVER_CUSTOM,
            nullptr,chars(env,hooks).c_str(),chars(env,dir).c_str(),chars(env,name).c_str(),nullptr,nullptr);
    } else handle=systemVulkan();
    auto info=inspect(handle);
    if (custom && info.error.empty() && !info.turnip) info.error="Turnip driver ID mismatch";
    if (!info.error.empty()) {
        env->ThrowNew(env->FindClass("java/lang/IllegalStateException"),info.error.c_str());
        return 0;
    }
    active=info.gpu+" / "+info.driver;
    return reinterpret_cast<jlong>(handle);
}
extern "C" JNIEXPORT jstring JNICALL Java_ch_zp_port_NativeBridge_nativeActiveDriver(JNIEnv *env,jclass) {
    return env->NewStringUTF(active.c_str());
}

