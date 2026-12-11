#!/usr/bin/env python3
"""Writes NTFSFS.xcodeproj: the host app (NTFS Drive) embedding the FSKit extension (ExtensionKit).

The extension target compiles Ext/*.swift together with ../Sources/NTFSCore/*.swift.
Run from this folder:  python3 gen_project.py
"""
import glob
import itertools
import os

TEAM = "T998ZQDGUB"
HOST_ID = "com.chowonki.NTFSDrive"
EXT_ID = "com.chowonki.NTFSDrive.ntfs"

here = os.path.dirname(os.path.abspath(__file__))
_c = itertools.count(1)


def nid():
    return "B1C2D3E4F5A6%012X" % next(_c)


ids = {k: nid() for k in """proj main_grp prod_grp host_grp ext_grp core_grp
host_plist_ref ext_plist_ref ext_ent_ref host_ent_ref host_app_ref ext_appex_ref embed_bf
host_tgt ext_tgt host_src_ph host_fw_ph host_res_ph host_embed_ph ext_src_ph ext_fw_ph ext_res_ph
icon_ref icon_bf fs_ph dep proxy proj_cfgs proj_dbg proj_rel host_cfgs host_dbg host_rel ext_cfgs ext_dbg ext_rel""".split()}

host_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(here, "Host", "*.swift")))
ext_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(here, "Ext", "*.swift")))
core_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(here, "..", "Sources", "NTFSCore", "*.swift")))
files = [("host", f) for f in host_files] + [("ext", f) for f in ext_files] + [("core", f) for f in core_files]
refs = {(g, f): (nid(), nid()) for g, f in files}   # (fileRef, buildFile)


def common(debug):
    return f"""				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CODE_SIGN_STYLE = Automatic;
				DEVELOPMENT_TEAM = {TEAM};
				ENABLE_HARDENED_RUNTIME = YES;
				MACOSX_DEPLOYMENT_TARGET = 26.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
				ONLY_ACTIVE_ARCH = {'YES' if debug else 'NO'};
				SWIFT_OPTIMIZATION_LEVEL = "{'-Onone' if debug else '-O'}";
				DEBUG_INFORMATION_FORMAT = dwarf;"""


def cfg(i, name, body):
    return f"""		{i} /* {name} */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
{body}
			}};
			name = {name};
		}};
"""


host_bs = f"""				INFOPLIST_FILE = Host/Info.plist;
				CODE_SIGN_ENTITLEMENTS = Host/Host.entitlements;
				PRODUCT_BUNDLE_IDENTIFIER = {HOST_ID};
				PRODUCT_NAME = "NTFS Drive";
				LD_RUNPATH_SEARCH_PATHS = "@executable_path/../Frameworks";
				ENABLE_USER_SCRIPT_SANDBOXING = NO;"""
ext_bs = f"""				INFOPLIST_FILE = Ext/Info.plist;
				PRODUCT_BUNDLE_IDENTIFIER = {EXT_ID};
				PRODUCT_NAME = NTFSFS;
				CODE_SIGN_ENTITLEMENTS = Ext/Ext.entitlements;
				SKIP_INSTALL = YES;
				LD_RUNPATH_SEARCH_PATHS = "@executable_path/../Frameworks @executable_path/../../../../Frameworks";"""

i = ids
file_refs = "".join(
    f'\t\t{refs[(g, f)][0]} = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "{f}"; sourceTree = "<group>"; }};\n'
    for g, f in files)
build_files = "".join(f'\t\t{refs[(g, f)][1]} = {{isa = PBXBuildFile; fileRef = {refs[(g, f)][0]}; }};\n' for g, f in files)
grp = lambda g: ", ".join(refs[(gg, f)][0] for gg, f in files if gg == g)
bf = lambda gs: ", ".join(refs[(g, f)][1] for g, f in files if g in gs)

pbx = f"""// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{

{build_files}		{i['embed_bf']} = {{isa = PBXBuildFile; fileRef = {i['ext_appex_ref']}; settings = {{ATTRIBUTES = (RemoveHeadersOnCopy, ); }}; }};

		{i['proxy']} = {{isa = PBXContainerItemProxy; containerPortal = {i['proj']}; proxyType = 1; remoteGlobalIDString = {i['ext_tgt']}; remoteInfo = NTFSFS; }};

		{i['host_embed_ph']} = {{
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "$(EXTENSIONS_FOLDER_PATH)";
			dstSubfolderSpec = 16;
			files = ( {i['embed_bf']}, );
			name = "Embed ExtensionKit Extensions";
			runOnlyForDeploymentPostprocessing = 0;
		}};

{file_refs}		{i['icon_ref']} = {{isa = PBXFileReference; lastKnownFileType = image.icns; path = AppIcon.icns; sourceTree = "<group>"; }};
		{i['icon_bf']} = {{isa = PBXBuildFile; fileRef = {i['icon_ref']}; }};
		{i['host_plist_ref']} = {{isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; }};
		{i['host_ent_ref']} = {{isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = Host.entitlements; sourceTree = "<group>"; }};
		{i['ext_plist_ref']} = {{isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; }};
		{i['ext_ent_ref']} = {{isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = Ext.entitlements; sourceTree = "<group>"; }};
		{i['host_app_ref']} = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = "NTFS Drive.app"; sourceTree = BUILT_PRODUCTS_DIR; }};
		{i['ext_appex_ref']} = {{isa = PBXFileReference; explicitFileType = "wrapper.extensionkit-extension"; includeInIndex = 0; path = NTFSFS.appex; sourceTree = BUILT_PRODUCTS_DIR; }};

		{i['host_fw_ph']} = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = ( ); runOnlyForDeploymentPostprocessing = 0; }};
		{i['ext_fw_ph']} = {{isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = ( ); runOnlyForDeploymentPostprocessing = 0; }};

		{i['main_grp']} = {{isa = PBXGroup; children = ( {i['host_grp']}, {i['ext_grp']}, {i['core_grp']}, {i['prod_grp']}, ); sourceTree = "<group>"; }};
		{i['prod_grp']} = {{isa = PBXGroup; children = ( {i['host_app_ref']}, {i['ext_appex_ref']}, ); name = Products; sourceTree = "<group>"; }};
		{i['host_grp']} = {{isa = PBXGroup; children = ( {grp('host')}, {i['icon_ref']}, {i['host_plist_ref']}, {i['host_ent_ref']}, ); path = Host; sourceTree = "<group>"; }};
		{i['ext_grp']} = {{isa = PBXGroup; children = ( {grp('ext')}, {i['ext_plist_ref']}, {i['ext_ent_ref']}, ); path = Ext; sourceTree = "<group>"; }};
		{i['core_grp']} = {{isa = PBXGroup; children = ( {grp('core')}, ); name = NTFSCore; path = ../Sources/NTFSCore; sourceTree = "<group>"; }};

		{i['host_tgt']} = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {i['host_cfgs']};
			buildPhases = ( {i['host_src_ph']}, {i['host_fw_ph']}, {i['host_res_ph']}, {i['host_embed_ph']}, {i['fs_ph']}, );
			buildRules = ( );
			dependencies = ( {i['dep']}, );
			name = NTFSDrive;
			productName = NTFSDrive;
			productReference = {i['host_app_ref']};
			productType = "com.apple.product-type.application";
		}};
		{i['ext_tgt']} = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {i['ext_cfgs']};
			buildPhases = ( {i['ext_src_ph']}, {i['ext_fw_ph']}, {i['ext_res_ph']}, );
			buildRules = ( );
			dependencies = ( );
			name = NTFSFS;
			productName = NTFSFS;
			productReference = {i['ext_appex_ref']};
			productType = "com.apple.product-type.extensionkit-extension";
		}};

		{i['proj']} = {{
			isa = PBXProject;
			attributes = {{ BuildIndependentTargetsInParallel = 1; LastSwiftUpdateCheck = 2700; LastUpgradeCheck = 2700; }};
			buildConfigurationList = {i['proj_cfgs']};
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = ko;
			hasScannedForEncodings = 0;
			knownRegions = ( en, ko, Base, );
			mainGroup = {i['main_grp']};
			productRefGroup = {i['prod_grp']};
			projectDirPath = "";
			projectRoot = "";
			targets = ( {i['host_tgt']}, {i['ext_tgt']}, );
		}};

		{i['fs_ph']} = {{
			isa = PBXShellScriptBuildPhase;
			alwaysOutOfDate = 1;
			buildActionMask = 2147483647;
			files = ( );
			inputPaths = ( );
			name = "Build Disk Utility format bundle";
			outputPaths = ( );
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/zsh;
			shellScript = "\\"$SRCROOT/build-fs-bundle.sh\\"\\n";
		}};
		{i['host_res_ph']} = {{isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = ( {i['icon_bf']}, ); runOnlyForDeploymentPostprocessing = 0; }};
		{i['ext_res_ph']} = {{isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = ( ); runOnlyForDeploymentPostprocessing = 0; }};
		{i['host_src_ph']} = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( {bf(['host'])}, ); runOnlyForDeploymentPostprocessing = 0; }};
		{i['ext_src_ph']} = {{isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( {bf(['ext', 'core'])}, ); runOnlyForDeploymentPostprocessing = 0; }};
		{i['dep']} = {{isa = PBXTargetDependency; target = {i['ext_tgt']}; targetProxy = {i['proxy']}; }};

{cfg(i['proj_dbg'], 'Debug', common(True))}{cfg(i['proj_rel'], 'Release', common(False))}{cfg(i['host_dbg'], 'Debug', host_bs)}{cfg(i['host_rel'], 'Release', host_bs)}{cfg(i['ext_dbg'], 'Debug', ext_bs)}{cfg(i['ext_rel'], 'Release', ext_bs)}
		{i['proj_cfgs']} = {{isa = XCConfigurationList; buildConfigurations = ( {i['proj_dbg']}, {i['proj_rel']}, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; }};
		{i['host_cfgs']} = {{isa = XCConfigurationList; buildConfigurations = ( {i['host_dbg']}, {i['host_rel']}, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; }};
		{i['ext_cfgs']} = {{isa = XCConfigurationList; buildConfigurations = ( {i['ext_dbg']}, {i['ext_rel']}, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; }};
	}};
	rootObject = {i['proj']};
}}
"""

os.makedirs(os.path.join(here, "NTFSFS.xcodeproj"), exist_ok=True)
with open(os.path.join(here, "NTFSFS.xcodeproj", "project.pbxproj"), "w") as f:
    f.write(pbx)
print("wrote NTFSFS.xcodeproj")
