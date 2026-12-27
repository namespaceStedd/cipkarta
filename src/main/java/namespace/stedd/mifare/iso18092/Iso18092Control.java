package namespace.stedd.mifare.iso18092;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.reader.TclMode;

import static namespace.stedd.mifare.iso18092.Iso18092Command.*;

/**
 * Управление устройствами и метками стандарта ISO 18092.
 * @author Namespace Stedd
 */
public class Iso18092Control extends CmdSystem {

    /**
     * Произвольный идентификатор для SDD в пассивном режиме связи на скоростях передачи данных fc/64 и fc/32.
     */
    private final byte[] nfcid3;

    /**
     * Создание центра управлению устройствами и метками стандарта ISO 18092.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public Iso18092Control(MifareReader reader) {
        super(reader);
        this.nfcid3 = ExoCollection.generateByteArray(10);
    }

    /**
     * Получение произвольного идентификатора для SDD в пассивном режиме связи на скоростях передачи данных fc/64 и fc/32.
     * @author Namespace Stedd
     * @return произвольный идентификатор для SDD в пассивном режиме связи на скоростях передачи данных fc/64 и fc/32
     */
    public byte[] getNfcid3() {
        return this.nfcid3;
    }

    /**
     * Активация устройства ISO18092.
     * @author Namespace Stedd
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param dsi индекс делителя отправки (от цели к инициатору) 0-2
     * @param dri индекс делителя приёма (от инициатора к цели) 0-2
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутаи),
     * должен быть не меньше 64 байт
     */
    public byte[] activateCard(byte did, DataRate dsi, DataRate dri, FrameSize fsl, byte... gi) {
        return this.activateCard(this.nfcid3, did, dsi, dri, fsl, gi);
    }

    /**
     * Активация устройства ISO18092.
     * @author Namespace Stedd
     * @param nfcid3i массив из 10 байт:
     *                <ol>
     *                    <li>при начальной скорости в 106kbps - NFCID3, генерируется случайным образом;</li>
     *                    <li>при скоростях 212/424kbps - байты 0-7 соответствуют NFCID2, а байты 8-9 должны быть установлены в 0.</li>
     *                </ol>
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param dsi индекс делителя отправки (от цели к инициатору) 0-2
     * @param dri индекс делителя приёма (от инициатора к цели) 0-2
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутаи),
     * должен быть не меньше 64 байт
     */
    public byte[] activateCard(byte[] nfcid3i, byte did, DataRate dsi, DataRate dri, FrameSize fsl, byte... gi) {
        return this.activateCard(nfcid3i, did, null, dsi, dri, fsl, gi);
    }

    /**
     * Активация устройства ISO18092.
     * @author Namespace Stedd
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param nad адрес узла: игнорируется, если bNadEnabled = 0
     * @param dsi индекс делителя отправки (от цели к инициатору) 0-2
     * @param dri индекс делителя приёма (от инициатора к цели) 0-2
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутаи),
     * должен быть не меньше 64 байт
     */
    public byte[] activateCard(byte did, Byte nad, DataRate dsi, DataRate dri, FrameSize fsl, byte... gi) {
        return this.activateCard(this.nfcid3, did, nad, dsi, dri, fsl, gi);
    }

    /**
     * Активация устройства ISO18092.
     * @author Namespace Stedd
     * @param nfcid3i массив из 10 байт:
     *                <ol>
     *                    <li>при начальной скорости в 106kbps - NFCID3, генерируется случайным образом;</li>
     *                    <li>при скоростях 212/424kbps - байты 0-7 соответствуют NFCID2, а байты 8-9 должны быть установлены в 0.</li>
     *                </ol>
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param nad адрес узла: игнорируется, если bNadEnabled = 0
     * @param dsi индекс делителя отправки (от цели к инициатору) 0-2
     * @param dri индекс делителя приёма (от инициатора к цели) 0-2
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутаи),
     * должен быть не меньше 64 байт
     */
    public byte[] activateCard(byte[] nfcid3i, byte did, Byte nad, DataRate dsi, DataRate dri, FrameSize fsl, byte... gi) {
        boolean nadEnable = nad != null;
        return this.getDynamicDataOnly(NFC663ActivateCard, ExoCollection.mergeArrays(
                ExoCollection.leadToLength(10, nfcid3i),
                new byte[] { (byte) Math.clamp(did, 0, 14) },
                nadEnable ? new byte[] { 0x01, nad } : new byte[] { 0x00 },
                new byte[] { dsi.getCode(), dri.getCode(), fsl.getCode(), (byte) gi.length },
                gi
        ));
    }

    /**
     * Отмена выбора ISO18092.
     * @author Namespace Stedd
     * @param deselectCommand тип отмены выбора NFC-карты
     * @return успех выбора
     */
    public boolean deselect(Deselect deselectCommand) {
        return this.applied(NFC663Deselect, deselectCommand.getCode());
    }

    /**
     * Обмен ISO18092.
     * @author Namespace Stedd
     * @param tclMode параметр опций
     * @param sendData буфер с данными для передачи
     * @return буфер для размещения принятых байт
     */
    public byte[] exchange(TclMode tclMode, byte[] sendData) {
        return this.getDynamicDataOnly(NFC663Exchange, ExoCollection.mergeArrays(
                tclMode.getOption(),
                ExoNumber.toByteArray((short) sendData.length),
                sendData
        ));
    }

    /**
     * Проверка присутствия ISO18092.
     * @author Namespace Stedd
     * @return успех проверки
     */
    public boolean presenceCheck() {
        return this.applied(NFC663PresenceCheck);
    }

    /**
     * Чтение заданного количества байт из указанного адреса EEPROM.
     * @author Namespace Stedd
     * @param addr адрес байта [192 (0x00c0); 6143 (0x17ff)]
     * @param length количество вычитываемых байт данных 1..127
     * @return массив, куда будут скопированы прочитанные байты данных
     */
    public byte[] e2Read(short addr, int length) {
        return this.getDynamicDataOnly(NFC663E2Read, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) Math.clamp(addr, 192, 6143)),
                (byte) Math.clamp(length, 1, 127)
        ));
    }

    /**
     * Запись одного байта данных в указанный адрес EEPROM.
     * @author Namespace Stedd
     * @param addr адрес байта [192 (0x00c0); 6143 (0x17ff)]
     * @param data записываемый байт данных
     * @return успех записи
     */
    public boolean e2Write(short addr, byte data) {
        return this.applied(NFC663E2Write, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) Math.clamp(addr, 192, 6143)),
                data
        ));
    }

    /**
     * Чтение серийного номера (NFCID3).
     * @author Namespace Stedd
     * @return серийный номер NFCID3 - 10 байт
     */
    public byte[] getSerialNo() {
        return this.getData(NFC663GetSerialNo);
    }

    /**
     * Запись нескольких байт данных в указанную страницу EEPROM.
     * @author Namespace Stedd
     * @param pageAddr адрес страницы [3 (0x03); 95 (0x5f)]
     * @param data указатель на массив байт данных (максимум 64 байта)
     * @return успех записи
     */
    public boolean e2WritePage(short pageAddr, byte[] data) {
        // Количество записываемых байт данных 1..64
        byte length = (byte) Math.clamp(data.length, 1, 64);
        // Выполнение команды
        return this.applied(NFC663E2WritePage, ExoCollection.mergeArrays(
                ExoNumber.toByteArray((short) Math.clamp(pageAddr, 3, 95)),
                new byte[] { length },
                ExoCollection.leadToLength(length, data)
        ));
    }

    /**
     * Запрос атрибутов ISO18092.
     * @author Namespace Stedd
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутами), должен быть не меньше 64 байт
     */
    public byte[] attributeRequest(byte did, FrameSize fsl, byte... gi) {
        return this.attributeRequest(this.nfcid3, did, fsl, gi);
    }

    /**
     * Запрос атрибутов ISO18092.
     * @author Namespace Stedd
     * @param nfcid3i массив из 10 байт:
     *                <ol>
     *                    <li>при начальной скорости в 106kbps - NFCID3, генерируется случайным образом;</li>
     *                    <li>при скоростях 212/424kbps - байты 0-7 соответствуют NFCID2, а байты 8-9 должны быть установлены в 0.</li>
     *                </ol>
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутами), должен быть не меньше 64 байт
     */
    public byte[] attributeRequest(byte[] nfcid3i, byte did, FrameSize fsl, byte... gi) {
        return this.attributeRequest(nfcid3i, did, null, fsl, gi);
    }

    /**
     * Запрос атрибутов ISO18092.
     * @author Namespace Stedd
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param nad адрес узла: игнорируется, если bNadEnabled = 0
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутами), должен быть не меньше 64 байт
     */
    public byte[] attributeRequest(byte did, byte nad, FrameSize fsl, byte... gi) {
        return this.attributeRequest(this.nfcid3, did, nad, fsl, gi);
    }

    /**
     * Запрос атрибутов ISO18092.
     * @author Namespace Stedd
     * @param nfcid3i массив из 10 байт:
     *                <ol>
     *                    <li>при начальной скорости в 106kbps - NFCID3, генерируется случайным образом;</li>
     *                    <li>при скоростях 212/424kbps - байты 0-7 соответствуют NFCID2, а байты 8-9 должны быть установлены в 0.</li>
     *                </ol>
     * @param did идентификатор устройства, "0" - не использовать, либо 1-14
     * @param nad адрес узла: игнорируется, если bNadEnabled = 0
     * @param fsl байт длины кадра 0-3
     * @param gi опционально, байты общей информации
     * @return буфер, куда будут записаны байты ATR (ответа с атрибутами), должен быть не меньше 64 байт
     */
    public byte[] attributeRequest(byte[] nfcid3i, byte did, Byte nad, FrameSize fsl, byte... gi) {
        boolean nadEnable = nad != null;
        return this.getDynamicDataOnly(NFC663AttributeRequest, ExoCollection.mergeArrays(
                ExoCollection.leadToLength(10, nfcid3i),
                new byte[] { (byte) Math.clamp(did, 0, 14) },
                nadEnable ? new byte[] { 0x01, nad } : new byte[] { 0x00 },
                new byte[] { fsl.getCode(), (byte) gi.length },
                gi
        ));
    }

    /**
     * Выбор параметров ISO18092.
     * @author Namespace Stedd
     * @param dsi индекс делителя отправки (от цели к инициатору) 0-2
     * @param dri индекс делителя приёма (от инициатора к цели) 0-2
     * @param fsl байт длины кадра 0-3
     * @return успех выбора
     */
    public boolean parameterSelect(DataRate dsi, DataRate dri, FrameSize fsl) {
        return this.applied(NFC663ParameterSelect, dsi.getCode(), dri.getCode(), fsl.getCode());
    }

    /**
     * Сброс протокола ISO18092.
     * @author Namespace Stedd
     * @return успех сброса
     */
    public boolean resetProtocol() {
        return this.applied(NFC663ResetProtocol);
    }

    /**
     * Установка конфигурации.
     * @author Namespace Stedd
     * @param parameterNumber идентификатор параметра
     * @param parameterValue значение параметра
     * @return успех установки
     */
    public boolean setConfig(NfcParameter parameterNumber, short parameterValue) {
        return this.applied(NFC663SetConfig, ExoCollection.mergeArrays(
                parameterNumber.getCode(),
                ExoNumber.toByteArray(parameterValue)
        ));
    }

    /**
     * Чтение конфигурации.
     * @author Namespace Stedd
     * @param parameterNumber идентификатор параметра
     * @return указатель на значение параметра
     */
    public short getConfig(NfcParameter parameterNumber) {
        return ExoNumber.toShort(this.getData(NFC663GetConfig, parameterNumber.getCode()));
    }

}
