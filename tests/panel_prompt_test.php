<?php

require_once __DIR__ . '/../app/bot.php';
require_once __DIR__ . '/../app/panel/Panel.php';
require_once __DIR__ . '/../app/i18n.php';

class PanelPromptBot extends Bot
{
    public array $conf = ['limitpage'=>5];
    public function __construct(array $dict, PanelStore $store)
    {
        $this->language='ru';
        $this->i18n=$dict;
        $this->adminVersion='fixture';
        $this->adminRole='owner';
        $this->admin=true;
        $this->panelActor='101';
        $this->transport = new PanelTransport($store,'101');
        $this->input=['chat'=>101,'from'=>101,'username'=>'fixture','message_id'=>7];
    }
    public function getPacConf() { return $this->conf; }
    public function pacConfUpdate(callable $fn) { return $fn($this->conf); }
    public function menu($type=false,$arg=false,$return=false) {}
    public function getHashBot($notset=false) { return 'fixture'; }
    public function getWgMsg() { return null; }
}

$dir = sys_get_temp_dir().'/panel-prompt-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
session_save_path($dir);
ini_set('session.use_cookies',0);
try {
    $store = new PanelStore($dir);
    foreach (['visible','dismiss','dismiss-reply','reset','reset-reply','menu'] as $case) {
        $bot = new PanelPromptBot($i,$store);
        $panel = new Panel($bot,['admin'=>[101]],$store);
        $bot->enterPage();
        $prompt = array_key_last($store->read()['messages']);
        if (str_starts_with($case,'reset')) $store->reset();
        if (str_starts_with($case,'dismiss')) $store->delete($prompt);
        if ($case === 'menu') {
            $bot->input['message']='/menu';
            $bot->session();
            session_write_close();
        }
        $rev = $store->read()['rev'];
        $bot->input['message_id']=$store->put(['own'=>true,'text'=>'17']);
        $bot->input['message']='17';
        $bot->input['reply']=str_ends_with($case,'-reply') ? $prompt : false;
        $bot->session();
        session_write_close();
        if (!empty($bot->input['reply'])) $bot->reply();
        if ($bot->conf['limitpage'] !== ($case==='visible'?17:5)) throw new RuntimeException("Unexpected prompt state: $case");
        foreach ([0,$rev] as $since) {
            $_GET=['since'=>$since];
            ob_start();
            (new ReflectionMethod(Panel::class,'state'))->invoke($panel);
            $result = json_decode(ob_get_clean(),true);
            foreach ($result['messages'] as $m) {
                if (!empty($m['deleted']) && array_keys($m)!==['id','rev','deleted']) throw new RuntimeException('Deleted message contains body');
            }
        }
    }
} finally {
    foreach (new FilesystemIterator($dir) as $file) {
        if ($file->isDir()) rmdir($file->getPathname());
        else unlink($file->getPathname());
    }
    rmdir($dir);
}
echo "panel prompts OK\n";
