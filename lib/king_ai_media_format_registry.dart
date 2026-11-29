/// Multimedia extension recognition for KING AI intake and processor routing.
/// Recognition does not imply a decoder is installed; original bytes are preserved.
class KingAiMediaFormatRegistry {
  KingAiMediaFormatRegistry._();

  static const imageExtensions = <String>{
    'jpg','jpeg','jpe','jfif','png','apng','gif','webp','avif','heic','heif',
    'bmp','dib','tif','tiff','svg','svgz','ico','icns','psd','psb','xcf',
    'ora','kra','clip','sai','sai2','raw','dng','cr2','cr3','nef','nrw',
    'arw','srf','sr2','orf','rw2','raf','pef','3fr','fff','iiq','k25',
    'kdc','dcr','mos','mrw','erf','mef','ptx','pxn','bay','rwl','srw',
    'x3f','jxl','jp2','j2k','jpf','jpx','jpm','exr','hdr','dds','ktx',
    'ktx2','basis','pvr','tga','pcx','ppm','pgm','pbm','pnm','pam',
    'fits','fit','fts','emf','wmf','cgm','eps','ai',
  };
  static const audioExtensions = <String>{
    'mp3','mp2','mp1','wav','wave','bwf','rf64','aiff','aif','aifc',
    'flac','alac','m4a','m4b','m4p','aac','adts','ogg','oga','opus',
    'spx','wma','asf','ape','wv','tta','tak','ofr','ofs','mpc','mp+',
    'mpp','ac3','eac3','ec3','dts','dtshd','truehd','amr','awb','3ga',
    '3g2','au','snd','voc','caf','raw','pcm','ulaw','mulaw','gsm',
    'mid','midi','kar','rmi','mod','xm','it','s3m','mptm','umx',
    'mt2','mo3','mka','ra','ram','rm','cda','dsf','dff','w64','ast',
    'brstm','bcstm','bfstm','adx','ahx','hca','wem','bnk','fsb','vgm',
    'vgz','spc','nsf','nsfe','gbs','gym','hes','kss','ay','sap','sid',
    'psf','psf2','minipsf','usf','2sf','gsf','ssf','qsf','xsf',
  };
  static const videoExtensions = <String>{
    'mp4','m4v','mkv','mk3d','webm','mov','qt','avi','divx','xvid',
    'wmv','asf','flv','f4v','f4p','f4a','f4b','mpeg','mpg','mpe',
    'm1v','m2v','m2p','m2t','m2ts','mts','ts','vob','ifo','ogv',
    '3gp','3g2','3gpp','3gpp2','dv','dif','yuv','y4m','rm','rmvb',
    'roq','nsv','nut','mxf','gxf','r3d','braw','ari','crm','mpv',
    'ivf','amv','mjpeg','mjpg','mj2','h264','264','avc','h265','265',
    'hevc','h266','266','vvc','av1','vp8','vp9','prores','dnxhd',
    'dnxhr','cine','ismv','isma','f4m',
  };
  static const subtitleExtensions = <String>{
    'srt','ass','ssa','vtt','sub','idx','sup','smi','sami','ttml',
    'dfxp','scc','stl','cap','mks',
  };
  static const animationExtensions = <String>{
    'gif','apng','webp','avif','jxl','lottie','tgs',
  };

  static String? categoryForName(String name) {
    final dot = name.lastIndexOf('.');
    if (dot < 0 || dot == name.length - 1) return null;
    final ext = name.substring(dot + 1).toLowerCase();
    if (subtitleExtensions.contains(ext)) return 'subtitle';
    if (imageExtensions.contains(ext)) return 'image';
    if (audioExtensions.contains(ext)) return 'audio';
    if (videoExtensions.contains(ext)) return 'video';
    return null;
  }

  static bool isRecognized(String name) => categoryForName(name) != null;
  static Set<String> get allExtensions => <String>{
    ...imageExtensions, ...audioExtensions, ...videoExtensions,
    ...subtitleExtensions,
  };
}
