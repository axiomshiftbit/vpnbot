<?php
ob_start();require __DIR__.'/managed_node_choice_dispatch_test.php';ob_end_clean();
$count=0;
foreach(['ru','en'] as $lang)foreach(['dpi','finalmask'] as $group)foreach(['fragment','noise'] as $kind){
 $base=new NodeChoiceDispatchFixture();$base->language=$lang;
 $presets=$kind==='fragment'?$base->fragmentPresets():$base->noisePresets();
 foreach($presets as $key=>$preset){
  $b=new NodeChoiceDispatchFixture();$b->language=$lang;$id='aabbccdd';
  $b->click("/nodeSettings $id $group");
  $buttons=array_column(array_merge(...end($b->screens)[1]),'callback_data');
  if(!in_array("/nodePreset $id {$group}_{$kind}",$buttons,true))throw new RuntimeException('Missing template entry');
  $b->click("/nodePreset $id {$group}_{$kind}");
  $buttons=array_column(array_merge(...end($b->screens)[1]),'callback_data');
  $cb="/nodePreset $id {$group}_{$kind} $key";
  if(!in_array($cb,$buttons,true))throw new RuntimeException('Missing full-bot template');
  $b->click($cb);$draft=$b->pacState['managed_nodes'][$id]['draft']['xray'][$group][$kind]??[];
  $expected=$kind==='fragment'?['enabled'=>true,'packets'=>$preset['packets'],'length'=>$preset['length'],'delay'=>$preset['interval'],'maxSplit'=>$preset['maxSplit']]:['enabled'=>true,'reset'=>'5-10','list'=>$preset['list']];
  if($draft!==$expected)throw new RuntimeException('Template did not prepare expected draft: '.$group.' '.$key);
  if(end($b->screens)[1][array_key_last(end($b->screens)[1])][0]['callback_data']!=="/nodeSettings $id")throw new RuntimeException('Wrong return after preset');
  if($b->events)throw new RuntimeException('Preset mutated remote before Apply');
  $count++;
 }
}
class NodeNoiseFixture extends NodeChoiceDispatchFixture {
    public ?string $noiseExport = null;
    public function sendFile($chat, $id_url_cFile, $caption = false, $to = false) {
        $this->noiseExport = $id_url_cFile->data;
        return ['ok'=>true];
    }
}
foreach (['dpi','finalmask'] as $group) {
    $path="xray.$group.noise.list";
    $item=['type'=>'str','packet'=>'<&>','delay'=>'0'];
    foreach (['{}','[{}]',json_encode([$item+['extra'=>'x']]),json_encode([array_diff_key($item,['delay'=>1])])] as $bad) {
        $b=new NodeNoiseFixture();
        $b->saveManagedNodeField($bad,$id,$path);
        if (isset($b->pacState['managed_nodes'][$id]['draft'])) throw new RuntimeException('Invalid JSON list saved');
    }
    foreach (['type','packet','delay'] as $key) {
        $b=new NodeNoiseFixture();
        $b->saveManagedNodeField(json_encode([[$key=>'']+$item]),$id,$path);
        if (isset($b->pacState['managed_nodes'][$id]['draft'])) throw new RuntimeException('Empty packet field saved');
    }
    foreach ([[],[$item],[$item,$item],array_fill(0,8,['packet'=>str_repeat('x',300)]+$item)] as $items) {
        $b=new NodeNoiseFixture();
        $b->saveManagedNodeField(json_encode($items),$id,$path);
        $b->click("/nodeField $id $path");
        preg_match('~<code>(.*?)</code>~s',end($b->screens)[0],$match);
        $text=html_entity_decode($match[1]??'',ENT_QUOTES);
        $copy=new NodeNoiseFixture();
        $copy->saveManagedNodeField($text,$id,$path);
        if (ManagedNodeFields::get($copy->pacState['managed_nodes'][$id]['draft']??[],$path)!==$items)
            throw new RuntimeException('Displayed JSON must be reusable');
    }
    $items=array_fill(0,8,['packet'=>str_repeat('x',600)]+$item);
    $b=new NodeNoiseFixture();
    $b->saveManagedNodeField(json_encode($items),$id,$path);
    $b->click("/nodeField $id $path");
    [$message,$keyboard]=end($b->screens);
    if (str_contains($message,'<code>') || !in_array("/nodeField $id $path file",array_column(array_merge(...$keyboard),'callback_data'),true))
        throw new RuntimeException('Long JSON needs a full file instead of a partial preview');
    $b->click("/nodeField $id $path file");
    if (json_decode($b->noiseExport??'',true)!==$items) throw new RuntimeException('Incomplete JSON export');
}
echo "PASS $count DPI and finalmask template button workflows\n";
