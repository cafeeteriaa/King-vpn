/// Central file-format recognition for KING AI intake and processor routing.
///
/// Recognition is deliberately separate from decoding, rendering, conversion,
/// and execution. Unknown formats remain importable; callers must preserve the
/// original bytes and report unavailable processors honestly.
class KingAiMediaFormatRegistry {
  KingAiMediaFormatRegistry._();

  static const imageExtensions = <String>{
    'jpg','jpeg','jpe','jfif','png','apng','gif','webp','avif','heic','heif',
    'bmp','dib','tif','tiff','svg','svgz','ico','icns','psd','psb','xcf',
    'ora','kra','clip','sai','sai2','raw','dng','cr2','cr3','nef','nrw',
    'arw','srf','sr2','orf','rw2','raf','pef','3fr','fff','iiq','k25','kdc',
    'dcr','mos','mrw','erf','mef','ptx','pxn','bay','rwl','srw','x3f','jxl',
    'jp2','j2k','jpf','jpx','jpm','exr','hdr','dds','ktx','ktx2','basis',
    'pvr','tga','pcx','ppm','pgm','pbm','pnm','pam','fits','fit','fts',
    'emf','wmf','cgm','eps','ai',
  };
  static const audioExtensions = <String>{
    'mp3','mp2','mp1','wav','wave','bwf','rf64','aiff','aif','aifc','flac',
    'alac','m4a','m4b','m4p','aac','adts','ogg','oga','opus','spx','wma',
    'asf','ape','wv','tta','tak','ofr','ofs','mpc','mp+','mpp','ac3','eac3',
    'ec3','dts','dtshd','truehd','amr','awb','3ga','3g2','au','snd','voc',
    'caf','raw','pcm','ulaw','mulaw','gsm','mid','midi','kar','rmi','mod',
    'xm','it','s3m','mptm','umx','mt2','mo3','mka','ra','ram','rm','cda',
    'dsf','dff','w64','ast','brstm','bcstm','bfstm','adx','ahx','hca','wem',
    'bnk','fsb','vgm','vgz','spc','nsf','nsfe','gbs','gym','hes','kss','ay',
    'sap','sid','psf','psf2','minipsf','usf','2sf','gsf','ssf','qsf','xsf',
  };
  static const videoExtensions = <String>{
    'mp4','m4v','mkv','mk3d','webm','mov','qt','avi','divx','xvid','wmv',
    'asf','flv','f4v','f4p','f4a','f4b','mpeg','mpg','mpe','m1v','m2v',
    'm2p','m2t','m2ts','mts','ts','vob','ifo','ogv','3gp','3g2','3gpp',
    '3gpp2','dv','dif','yuv','y4m','rm','rmvb','roq','nsv','nut','mxf','gxf',
    'r3d','braw','ari','crm','mpv','ivf','amv','mjpeg','mjpg','mj2','h264',
    '264','avc','h265','265','hevc','h266','266','vvc','av1','vp8','vp9',
    'prores','dnxhd','dnxhr','cine','ismv','isma','f4m',
  };
  static const archiveExtensions = <String>{
    'zip','zipx','rar','r00','7z','7zip','tar','gz','gzip','tgz','bz2','tbz',
    'tbz2','xz','txz','zst','tzst','lz','lzma','lzo','lz4','br','cab','arj',
    'lzh','lha','ace','alz','arc','ark','z','sz','sit','sitx','sea','stuffit',
    'dmg','iso','img','udf','vhd','vhdx','vmdk','vdi','qcow','qcow2','ova',
    'ovf','wim','esd','swm','msix','appx','appxbundle','xar','cpio','deb',
    'rpm','apk','apks','aab','xapk','ipa','nupkg','whl','gem','crate','vsix',
    'jar','war','ear','par','phar','pak','bundle','asar','cbz','cbr','cb7',
    'cbt','cba','001','part1','backup','bak','bkp',
  };
  static const documentExtensions = <String>{
    'pdf','doc','docx','docm','dot','dotx','odt','ott','rtf','wps','pages',
    'tex','latex','bib','xps','oxps','djvu','djv','ps','xls','xlsx','xlsm',
    'xlsb','xlt','xltx','ods','ots','csv','tsv','numbers','ppt','pptx','pptm',
    'pps','ppsx','pot','potx','odp','otp','key','pub','one','onepkg','vsd',
    'vsdx','vssx','vstx','mpp','mpt','epub','mobi','azw','azw3','azw4','kfx',
    'fb2','fb3','lit','pdb','prc','chm','hlp','md','markdown','rst','adoc',
    'asciidoc','org','abw','zabw','hwp','hwpx','wpd','qxd','qxp',
  };
  static const codeExtensions = <String>{
    'dart','kt','kts','java','class','py','pyw','pyc','pyo','js','mjs','cjs',
    'jsx','ts','tsx','mts','cts','rs','go','mod','sum','c','h','cc','hh',
    'cpp','hpp','cxx','hxx','cs','fs','fsx','vb','swift','m','mm','rb','rake',
    'php','phtml','pl','pm','lua','r','jl','ex','exs','erl','hrl','hs','lhs',
    'scala','sc','clj','cljs','cljc','edn','groovy','gvy','gradle','ktm','sh',
    'bash','zsh','fish','bat','cmd','ps1','psm1','psd1','vbs','vbe','wsf',
    'hta','html','htm','xhtml','css','scss','sass','less','styl','vue',
    'svelte','astro','sql','prisma','graphql','gql','proto','thrift','avsc',
    'jsonnet','dhall','nix','tf','tfvars','hcl','bicep','yaml','yml','toml',
    'ini','cfg','conf','properties','env','xml','xsd','xsl','xslt','dtd',
    'svg','make','mk','cmake','cmakelists','ninja','meson','bazel','bzl',
    'dockerfile','containerfile','ipynb','rmd','qmd','sol','vy','move',
    'cairo','asm','s','wasm','wat','wast','ll','bc','mlir','metal','cu',
    'cuh','cl','glsl','vert','frag','geom','tesc','tese','comp','hlsl','fx',
    'shader','gd','gdscript','tscn','tres','unity','prefab','asset','mat',
    'uasset','umap','blueprint','xcodeproj','xcworkspace','pbxproj',
  };
  static const textDataExtensions = <String>{
    'txt','text','log','out','err','csv','tsv','json','jsonl','ndjson','xml',
    'yaml','yml','toml','ini','cfg','conf','config','properties','md',
    'markdown','rst','rstx','adoc','org','rtf','html','htm','ics','vcf',
    'eml','mbox','msg','pst','ost','vcs','url','webloc','desktop','lnk','reg',
    'plist','manifest','lock','sum','sha1','sha256','sha512','md5','asc',
    'sig','pem','crt','cer','der','csr','pub','key','kdb','p12','pfx','jks',
    'keystore',
  };
  static const engineeringExtensions = <String>{
    'stl','obj','fbx','gltf','glb','3ds','blend','dae','3mf','amf','step',
    'stp','iges','igs','brep','sat','sab','dwg','dxf','dgn','ifc','rvt',
    'rfa','rte','rft','skp','3dm','sldprt','sldasm','slddrw','ipt','iam',
    'idw','f3d','f3z','prt','asm','catpart','catproduct','catdrawing','jt',
    'x_t','x_b','par','sldlfp','gcode','gco','nc','tap','stpnc','dcm',
    'dicom','nii','nrrd','mha','mhd','vti','vtk','vtu','ply','las','laz',
    'e57','pcd','pts','xyz','grd','dem',
  };
  static const scientificExtensions = <String>{
    'fits','fit','fts','h5','hdf5','hdf','nc','netcdf','cdf','mat','sav',
    'por','sas7bdat','dta','rds','rdata','parquet','orc','avro','arrow',
    'feather','pkl','pickle','joblib','npy','npz','pt','pth','onnx',
    'safetensors','gguf','ggml','model','tflite','pb','ckpt','checkpoint',
    'keras','sqlite','sqlite3','db','mdb','accdb','dbf','sqlitedb','realm',
    'leveldb','lmdb','rocksdb',
  };
  static const fontExtensions = <String>{
    'ttf','otf','woff','woff2','eot','fon','fnt','pfb','pfm','afm','sfd',
    'ufo','designspace','glyphs','vfb','vfc','bdf','pcf','cff',
  };
  static const executableExtensions = <String>{
    'exe','dll','so','dylib','a','lib','o','obj','bin','elf','com','msi',
    'msp','mst','app','appimage','deb','rpm','run','shar','apk','aab','ipa',
    'sys','drv','ocx','scr','efi',
  };
  static const subtitleExtensions = <String>{
    'srt','ass','ssa','vtt','sub','idx','sup','smi','sami','ttml','dfxp',
    'scc','cap','mks',
  };
  static const animationExtensions = <String>{
    'gif','apng','webp','avif','jxl','lottie','tgs',
  };

  /// Filenames without a conventional extension that have stable semantics.
  static const extensionlessCodeNames = <String>{
    'dockerfile','containerfile','makefile','gnumakefile','cmakelists.txt',
    'build','workspace','gemfile','rakefile','procfile','justfile',
    'vagrantfile','configure','configure.ac','configure.in','meson.build',
    'cargo.lock','go.sum','go.mod','jenkinsfile','gradlew','gradlew.bat',
    'license','licence','readme','changelog','contributing',
  };
  static const dotfileTextNames = <String>{
    '.gitignore','.gitattributes','.gitmodules','.gitconfig','.dockerignore',
    '.editorconfig','.npmrc','.yarnrc','.nvmrc','.python-version',
    '.ruby-version','.tool-versions','.bashrc','.zshrc','.profile','.env',
    '.env.example','.prettierrc','.eslintrc','.browserslistrc',
  };

  /// Compound suffixes are checked before simple extensions.
  static const Map<String, String> _compoundExtensions = <String, String>{
    'nii.gz': 'engineering',
    'tar.gz': 'archive',
    'tar.bz2': 'archive',
    'tar.xz': 'archive',
    'tar.zst': 'archive',
    'tar.lz': 'archive',
    'tar.lzma': 'archive',
    'tar.lzo': 'archive',
    'tar.lz4': 'archive',
    'tar.br': 'archive',
    'user.js': 'code',
    'd.ts': 'code',
    'gradle.kts': 'code',
    'cmake.in': 'code',
    'config.json': 'text',
  };

  static String _leaf(String name) =>
      name.replaceAll('\\', '/').split('/').last.toLowerCase();

  static bool _contains(Set<String> values, String value) =>
      values.any((item) => item.toLowerCase() == value);

  static String? extensionForName(String name) {
    final leaf = _leaf(name);
    if (leaf.isEmpty || leaf == '.' || leaf == '..') return null;
    final compound = _compoundExtensions.keys
        .where((suffix) => leaf.endsWith('.$suffix'))
        .toList()
      ..sort((a, b) => b.length.compareTo(a.length));
    if (compound.isNotEmpty) return compound.first;
    final dot = leaf.lastIndexOf('.');
    if (dot <= 0 || dot == leaf.length - 1) return null;
    return leaf.substring(dot + 1);
  }

  /// Best-effort magic-byte identification. A missing/unknown signature never
  /// prevents import and never overrides preservation of the original bytes.
  static String? categoryForSignature(List<int> bytes) {
    bool starts(List<int> signature) {
      if (bytes.length < signature.length) return false;
      for (var i = 0; i < signature.length; i++) {
        if (bytes[i] != signature[i]) return false;
      }
      return true;
    }

    String ascii(int start, int end) {
      if (bytes.length < end) return '';
      return String.fromCharCodes(bytes.sublist(start, end));
    }

    if (starts(const [0x50,0x4b,0x03,0x04]) ||
        starts(const [0x50,0x4b,0x05,0x06]) ||
        starts(const [0x50,0x4b,0x07,0x08]) ||
        starts(const [0x52,0x61,0x72,0x21]) ||
        starts(const [0x37,0x7a,0xbc,0xaf,0x27,0x1c]) ||
        starts(const [0x1f,0x8b]) ||
        starts(const [0x42,0x5a,0x68]) ||
        starts(const [0xfd,0x37,0x7a,0x58,0x5a,0x00]) ||
        starts(const [0x28,0xb5,0x2f,0xfd]) ||
        starts(const [0x4d,0x53,0x43,0x46])) return 'archive';
    if (ascii(0, 5) == '%PDF-') return 'document';
    if (starts(const [0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]) ||
        starts(const [0xff,0xd8,0xff]) ||
        ascii(0, 3) == 'GIF' ||
        ascii(0, 2) == 'BM' ||
        starts(const [0x49,0x49,0x2a,0x00]) ||
        starts(const [0x4d,0x4d,0x00,0x2a]) ||
        ascii(0, 4) == 'qoif') return 'image';
    if (ascii(0, 4) == 'fLaC' ||
        ascii(0, 4) == 'OggS' ||
        ascii(0, 3) == 'ID3' ||
        starts(const [0x4f,0x50,0x55,0x53]) ||
        (bytes.length > 1 &&
            bytes[0] == 0xff && (bytes[1] & 0xe0) == 0xe0)) return 'audio';
    if (ascii(0, 4) == 'RIFF') {
      final form = ascii(8, 12);
      if (form == 'WAVE') return 'audio';
      if (form == 'WEBP') return 'image';
      if (form == 'AVI ') return 'video';
    }
    if (ascii(4, 8) == 'ftyp' ||
        starts(const [0x1a,0x45,0xdf,0xa3])) return 'video';
    if (ascii(0, 15) == 'SQLite format 3' &&
        bytes.length > 15 && bytes[15] == 0) return 'data';
    if (starts(const [0x7f,0x45,0x4c,0x46]) ||
        starts(const [0x4d,0x5a])) return 'executable';
    if (starts(const [0x00,0x61,0x73,0x6d])) return 'executable';
    if (starts(const [0x53,0x51,0x4c,0x69])) return 'data';
    return null;
  }

  static String? categoryForName(String name) {
    final leaf = _leaf(name);
    if (leaf.isEmpty || leaf == '.' || leaf == '..') return null;
    if (extensionlessCodeNames.contains(leaf)) return 'code';
    if (dotfileTextNames.contains(leaf)) return 'text';

    final extension = extensionForName(leaf);
    if (extension == null) return null;
    final compoundCategory = _compoundExtensions[extension];
    if (compoundCategory != null) return compoundCategory;

    // Semantic precedence is intentional for overlapping suffixes:
    // subtitles/animation before broad media, then documents before code/data.
    if (_contains(subtitleExtensions, extension)) return 'subtitle';
    if (_contains(animationExtensions, extension) ||
        _contains(imageExtensions, extension)) return 'image';
    if (_contains(audioExtensions, extension)) return 'audio';
    if (_contains(videoExtensions, extension)) return 'video';
    if (_contains(archiveExtensions, extension)) return 'archive';
    if (_contains(documentExtensions, extension)) return 'document';
    if (_contains(codeExtensions, extension)) return 'code';
    if (_contains(textDataExtensions, extension)) return 'text';
    if (_contains(engineeringExtensions, extension)) return 'engineering';
    if (_contains(scientificExtensions, extension)) return 'data';
    if (_contains(fontExtensions, extension)) return 'font';
    if (_contains(executableExtensions, extension)) return 'executable';
    return null;
  }

  static bool isRecognized(String name) => categoryForName(name) != null;

  static Set<String> get allExtensions => <String>{
    ...imageExtensions, ...audioExtensions, ...videoExtensions,
    ...subtitleExtensions, ...archiveExtensions, ...documentExtensions,
    ...codeExtensions, ...textDataExtensions, ...engineeringExtensions,
    ...scientificExtensions, ...fontExtensions, ...executableExtensions,
    ..._compoundExtensions.keys,
  };
}
